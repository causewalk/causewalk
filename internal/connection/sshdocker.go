package connection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Docker access modes over SSH.
const (
	DockerViaStreamLocal = "socket forwarding"
	DockerViaDialStdio   = "docker system dial-stdio"
)

// DockerDialer reaches the Docker daemon socket on an SSH target. It forwards
// the socket (direct-streamlocal) and, if the server refuses that, falls back
// to `docker system dial-stdio`. The first mode that works is kept.
type DockerDialer struct {
	s      *SSH
	socket string

	mu   sync.Mutex
	mode string
}

// DockerDialer returns a dialer for the Docker socket at path on the target.
func (s *SSH) DockerDialer(path string) *DockerDialer {
	return &DockerDialer{s: s, socket: path}
}

// Mode is how the daemon was reached ("" before the first dial).
func (d *DockerDialer) Mode() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mode
}

// Via describes the path for reports, e.g. "ssh deploy@host:22 (socket forwarding)".
func (d *DockerDialer) Via() string {
	v := d.s.Describe().Description
	if m := d.Mode(); m != "" {
		v += " (" + m + ")"
	}
	return v
}

// DialContext implements Dialer; network and addr are ignored.
func (d *DockerDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	d.mu.Lock()
	mode := d.mode
	d.mu.Unlock()

	if mode != DockerViaDialStdio {
		c, err := d.s.client.DialContext(ctx, "unix", d.socket)
		if err == nil {
			d.setMode(DockerViaStreamLocal)
			return c, nil
		}
		var oce *ssh.OpenChannelError
		if mode == DockerViaStreamLocal || !errors.As(err, &oce) {
			return nil, fmt.Errorf("forward %s: %w", d.socket, err)
		}
		// Forwarding refused or the socket is not where we looked: let the
		// remote docker CLI find the daemon (it honours the target's own
		// DOCKER_HOST and context).
		sc, serr := d.dialStdio(ctx)
		if serr != nil {
			return nil, fmt.Errorf("forward %s: %w; fallback %s: %w", d.socket, err, DockerViaDialStdio, serr)
		}
		d.setMode(DockerViaDialStdio)
		return sc, nil
	}
	return d.dialStdio(ctx)
}

func (d *DockerDialer) setMode(m string) {
	d.mu.Lock()
	if d.mode == "" {
		d.mode = m
	}
	d.mu.Unlock()
}

func (d *DockerDialer) dialStdio(ctx context.Context) (net.Conn, error) {
	argv, err := CommandArgv(CmdDockerDialStdio)
	if err != nil {
		return nil, err
	}
	sess, err := d.s.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	c := &stdioConn{sess: sess, stdin: stdin, stdout: stdout, stderr: &capBuffer{max: 2048}}
	sess.Stderr = c.stderr
	if err := sess.Start(shellLine(argv)); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("start %s: %w", strings.Join(argv, " "), err)
	}
	if ctx.Err() != nil {
		_ = c.Close()
		return nil, ctx.Err()
	}
	return c, nil
}

// stdioConn is a net.Conn over a command's stdin/stdout.
type stdioConn struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	stderr *capBuffer
	once   sync.Once
	// waitOnce guards Session.Wait, which must not be called twice.
	waitOnce sync.Once
}

func (c *stdioConn) Read(p []byte) (int, error) {
	n, err := c.stdout.Read(p)
	if n == 0 && errors.Is(err, io.EOF) {
		err = c.remoteErr(err)
	}
	return n, err
}

func (c *stdioConn) Write(p []byte) (int, error) {
	n, err := c.stdin.Write(p)
	if err != nil {
		err = c.remoteErr(err)
	}
	return n, err
}

// remoteErr replaces an EOF with what the command said on stderr, if anything
// (e.g. "permission denied while trying to connect to the Docker daemon socket").
func (c *stdioConn) remoteErr(err error) error {
	c.waitOnce.Do(func() { _ = c.sess.Wait() }) // a second Wait would block
	if msg := strings.TrimSpace(c.stderr.String()); msg != "" {
		return fmt.Errorf("remote docker: %s", msg)
	}
	return err
}

func (c *stdioConn) Close() error {
	c.once.Do(func() {
		_ = c.stdin.Close()
		_ = c.sess.Close()
	})
	return nil
}

type stdioAddr struct{}

func (stdioAddr) Network() string { return "stdio" }
func (stdioAddr) String() string  { return "docker-dial-stdio" }

func (c *stdioConn) LocalAddr() net.Addr                { return stdioAddr{} }
func (c *stdioConn) RemoteAddr() net.Addr               { return stdioAddr{} }
func (c *stdioConn) SetDeadline(_ time.Time) error      { return nil }
func (c *stdioConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *stdioConn) SetWriteDeadline(_ time.Time) error { return nil }

// capBuffer keeps the first max bytes written to it.
type capBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *capBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *capBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
