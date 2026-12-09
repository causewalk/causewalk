// Package sshtest is an in-process SSH server for tests. It supports what
// StackDoctor uses: public-key auth, unix socket forwarding
// (direct-streamlocal), TCP forwarding (direct-tcpip, for ProxyJump) and the
// allowlisted `docker system dial-stdio` command.
package sshtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Options configure a Server.
type Options struct {
	// Authorized are the client keys that may log in.
	Authorized []ssh.PublicKey
	// Sockets maps a socket path on the "remote" side to a real local socket.
	Sockets map[string]string
	// NoStreamLocal refuses socket forwarding (AllowStreamLocalForwarding no).
	NoStreamLocal bool
	// DialStdioSocket is the local socket `docker system dial-stdio` proxies
	// to; "" makes the command fail with DialStdioError.
	DialStdioSocket string
	DialStdioError  string
	// Exec answers other commands, keyed by the exact command line received
	// (quoted argv, e.g. `'env' 'LC_ALL=C' 'cat' '/proc/loadavg'`). Unknown
	// commands exit 127 like a missing program.
	Exec map[string]ExecResult
}

// ExecResult is a canned command result.
type ExecResult struct {
	Stdout, Stderr string
	Exit           uint32
}

// Server is a running test SSH server.
type Server struct {
	t       testing.TB
	ln      net.Listener
	opt     Options
	HostKey ssh.PublicKey
	cfg     *ssh.ServerConfig

	mu       sync.Mutex
	commands []string
	channels []string
}

// NewKey returns a fresh ed25519 signer.
func NewKey(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Start runs a server on 127.0.0.1 until the test ends.
func Start(t testing.TB, opt Options) *Server {
	t.Helper()
	host := NewKey(t)
	s := &Server{t: t, opt: opt, HostKey: host.PublicKey()}
	s.cfg = &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, k := range opt.Authorized {
				if string(k.Marshal()) == string(key.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("unknown key")
		},
	}
	s.cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

// Addr is host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Commands are the exec commands clients ran, verbatim.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// Channels are the channel types clients opened, with their target.
func (s *Server) Channels() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.channels...)
}

func (s *Server) record(list *[]string, v string) {
	s.mu.Lock()
	*list = append(*list, v)
	s.mu.Unlock()
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	sc, chans, reqs, err := ssh.NewServerConn(c, s.cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "direct-streamlocal@openssh.com":
			var p struct {
				Path      string
				Reserved0 string
				Reserved1 uint32
			}
			if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
				_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
				continue
			}
			s.record(&s.channels, "streamlocal "+p.Path)
			if s.opt.NoStreamLocal {
				_ = nc.Reject(ssh.Prohibited, "administratively prohibited")
				continue
			}
			local, ok := s.opt.Sockets[p.Path]
			if !ok {
				_ = nc.Reject(ssh.ConnectionFailed, "open failed")
				continue
			}
			go proxy(nc, "unix", local)
		case "direct-tcpip":
			var p struct {
				Host     string
				Port     uint32
				OrigHost string
				OrigPort uint32
			}
			if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
				_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
				continue
			}
			addr := net.JoinHostPort(p.Host, itoa(p.Port))
			s.record(&s.channels, "tcpip "+addr)
			go proxy(nc, "tcp", addr)
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go s.session(ch, creqs)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &p); err != nil {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		s.record(&s.commands, p.Command)
		code := uint32(0)
		if p.Command == `'docker' 'system' 'dial-stdio'` && s.opt.DialStdioSocket != "" {
			if c, err := net.Dial("unix", s.opt.DialStdioSocket); err == nil {
				pipe(ch, c)
			} else {
				code = 1
			}
		} else if r, ok := s.opt.Exec[p.Command]; ok {
			_, _ = ch.Write([]byte(r.Stdout))
			_, _ = ch.Stderr().Write([]byte(r.Stderr))
			code = r.Exit
		} else if p.Command == `'docker' 'system' 'dial-stdio'` && s.opt.DialStdioError != "" {
			_, _ = ch.Stderr().Write([]byte(s.opt.DialStdioError + "\n"))
			code = 1
		} else {
			_, _ = ch.Stderr().Write([]byte("sh: 1: command not found\n"))
			code = 127
		}
		status := make([]byte, 4)
		binary.BigEndian.PutUint32(status, code)
		_, _ = ch.SendRequest("exit-status", false, status)
		return
	}
}

func proxy(nc ssh.NewChannel, network, addr string) {
	c, err := net.Dial(network, addr)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	pipe(ch, c)
	_ = ch.Close()
}

// pipe copies both ways until either side is done.
func pipe(ch ssh.Channel, c net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, ch)
		if uc, ok := c.(interface{ CloseWrite() error }); ok {
			_ = uc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, c)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = c.Close()
}

func itoa(n uint32) string {
	var b [10]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(b[i:])
}
