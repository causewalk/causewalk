package connection_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/connection/sshtest"
)

// shortDir returns a directory whose path is short enough for unix sockets.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

type home struct {
	t    *testing.T
	dir  string
	env  connection.SSHEnv
	key  ssh.Signer
	auth []ssh.PublicKey
}

// newHome makes a fake home with an unencrypted ~/.ssh/id_ed25519.
func newHome(t *testing.T) *home {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ".ssh", "id_ed25519"), string(pem.EncodeToMemory(block)))
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &home{t: t, dir: dir, key: signer, auth: []ssh.PublicKey{signer.PublicKey()},
		env: connection.SSHEnv{Home: dir, LocalUser: "tester", Getenv: func(string) string { return "" }}}
}

func (h *home) config(s string)             { writeFile(h.t, filepath.Join(h.dir, ".ssh", "config"), s) }
func (h *home) knownHosts() string          { return filepath.Join(h.dir, ".ssh", "known_hosts") }
func (h *home) opts() connection.SSHOptions { return connection.SSHOptions{Env: h.env} }

func (h *home) trust(addr string, key ssh.PublicKey) {
	f, err := os.OpenFile(h.knownHosts(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(addr)}, key))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestResolveSSH(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	h.config(`
Host prod
  HostName 10.0.0.5
  User deploy
  Port 2222
  IdentityFile ~/.ssh/prod_key
  ProxyJump bastion
Host *.internal
  User ops
Host *
  UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/extra_hosts
`)
	tests := []struct {
		spec string
		want string // user@host:port
		jump string
		err  string
	}{
		{spec: "prod", want: "deploy@10.0.0.5:2222", jump: "bastion"},
		{spec: "root@prod", want: "root@10.0.0.5:2222", jump: "bastion"},
		{spec: "db.internal", want: "ops@db.internal:22"},
		{spec: "plain.example", want: "tester@plain.example:22"},
		{spec: "me@plain.example:2200", want: "me@plain.example:2200"},
		{spec: "ssh://me@plain.example:2201", want: "me@plain.example:2201"},
		{spec: "me@[2001:db8::1]:22", want: "me@[2001:db8::1]:22"},
		{spec: "ssh://me:pw@host", err: "must not contain a password"},
		{spec: "-oProxyCommand=x", err: "invalid ssh destination"},
		{spec: "host;rm", err: "invalid ssh destination"},
		{spec: "host:99999", err: "invalid port"},
	}
	for _, tt := range tests {
		d, err := connection.ResolveSSH(h.env, tt.spec)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: err %v, want %q", tt.spec, err, tt.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tt.spec, err)
			continue
		}
		if d.String() != tt.want || d.ProxyJump != tt.jump {
			t.Errorf("%s: got %s jump %q, want %s jump %q", tt.spec, d, d.ProxyJump, tt.want, tt.jump)
		}
	}
	d, _ := connection.ResolveSSH(h.env, "prod")
	if len(d.IdentityFiles) != 1 || d.IdentityFiles[0] != filepath.Join(h.dir, ".ssh", "prod_key") {
		t.Errorf("identity files %v", d.IdentityFiles)
	}
	if len(d.KnownHostsFiles) != 2 || !strings.HasSuffix(d.KnownHostsFiles[1], "extra_hosts") {
		t.Errorf("known hosts files %v", d.KnownHostsFiles)
	}
}

func TestUnknownHostRefusedWithFingerprint(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	srv := sshtest.Start(t, sshtest.Options{Authorized: h.auth})

	_, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), h.opts())
	var unknown *connection.UnknownHostError
	if !errors.As(err, &unknown) {
		t.Fatalf("want UnknownHostError, got %v", err)
	}
	fp := ssh.FingerprintSHA256(srv.HostKey)
	if !strings.Contains(err.Error(), fp) || !strings.Contains(err.Error(), "--accept-new-host") {
		t.Errorf("error must show fingerprint %s and the flag: %v", fp, err)
	}
	if _, statErr := os.Stat(h.knownHosts()); statErr == nil {
		t.Error("known_hosts must not be written without --accept-new-host")
	}

	// --accept-new-host records the key; afterwards no flag is needed.
	o := h.opts()
	o.AcceptNewHost = true
	c, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), o)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c, err = connection.DialSSH(ctx(t), "me@"+srv.Addr(), h.opts())
	if err != nil {
		t.Fatalf("recorded key not trusted: %v", err)
	}
	c.Close()
}

func TestChangedHostKeyAlwaysRefused(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	srv := sshtest.Start(t, sshtest.Options{Authorized: h.auth})
	h.trust(srv.Addr(), sshtest.NewKey(t).PublicKey()) // some other ed25519 key

	o := h.opts()
	o.AcceptNewHost = true
	_, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), o)
	var changed *connection.HostKeyChangedError
	if !errors.As(err, &changed) {
		t.Fatalf("want HostKeyChangedError, got %v", err)
	}
	if !strings.Contains(err.Error(), ssh.FingerprintSHA256(srv.HostKey)) || !strings.Contains(err.Error(), "known_hosts:1") {
		t.Errorf("error must show the offered fingerprint and the known_hosts line: %v", err)
	}
}

func TestAgentAuthAndKeyFailures(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	// The server only accepts a key that lives in the agent, not on disk.
	_, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentSigner, _ := ssh.NewSignerFromKey(agentPriv)
	srv := sshtest.Start(t, sshtest.Options{Authorized: []ssh.PublicKey{agentSigner.PublicKey()}})
	h.trust(srv.Addr(), srv.HostKey)

	// Without the agent: authentication fails and says so.
	_, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), h.opts())
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("want authentication failure, got %v", err)
	}

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: agentPriv}); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortDir(t), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(keyring, c); c.Close() }()
		}
	}()
	o := h.opts()
	o.Env.Getenv = func(k string) string {
		if k == "SSH_AUTH_SOCK" {
			return sock
		}
		return ""
	}
	c, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), o)
	if err != nil {
		t.Fatalf("agent auth: %v", err)
	}
	c.Close()
}

func TestEncryptedKeyIsSkippedWithHint(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(h.dir, ".ssh", "enc_key")
	writeFile(t, enc, string(pem.EncodeToMemory(block)))
	srv := sshtest.Start(t, sshtest.Options{Authorized: h.auth})
	h.trust(srv.Addr(), srv.HostKey)
	host, port, _ := net.SplitHostPort(srv.Addr())
	h.config(fmt.Sprintf("Host box\n  HostName %s\n  Port %s\n  IdentityFile %s\n", host, port, enc))

	_, err = connection.DialSSH(ctx(t), "box", h.opts())
	if err == nil || !strings.Contains(err.Error(), "ssh-add "+enc) {
		t.Fatalf("want a hint to load the encrypted key into ssh-agent, got %v", err)
	}
}

// When the TCP connection fails, no credential was offered, so notes about
// skipped keys would point the user at the wrong problem.
func TestConnectFailureHasNoKeyNotes(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(h.dir, ".ssh", "enc_key")
	writeFile(t, enc, string(pem.EncodeToMemory(block)))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens here any more: connection refused
	host, port, _ := net.SplitHostPort(addr)
	usable := filepath.Join(h.dir, ".ssh", "id_ed25519")
	h.config(fmt.Sprintf("Host box\n  HostName %s\n  Port %s\n  IdentityFile %s\n  IdentityFile %s\n", host, port, enc, usable))

	_, err = connection.DialSSH(ctx(t), "box", h.opts())
	if err == nil || !strings.Contains(err.Error(), "connect:") {
		t.Fatalf("want a connect error, got %v", err)
	}
	if strings.Contains(err.Error(), "identity file") {
		t.Errorf("key notes on a TCP failure: %v", err)
	}
}

// fakeDocker answers GET /_ping on a unix socket.
func fakeDocker(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(shortDir(t), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "read-only", http.StatusMethodNotAllowed)
			return
		}
		fmt.Fprint(w, "OK")
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	return sock
}

func ping(t *testing.T, d connection.Dialer) error {
	t.Helper()
	c, err := d.DialContext(ctx(t), "unix", "")
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := fmt.Fprint(c, "GET /_ping HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func TestDockerDialer(t *testing.T) {
	t.Parallel()
	sock := fakeDocker(t)
	tests := []struct {
		name     string
		opt      sshtest.Options
		wantMode string
		wantErr  string
	}{
		{name: "socket forwarding", opt: sshtest.Options{Sockets: map[string]string{"/var/run/docker.sock": sock}},
			wantMode: connection.DockerViaStreamLocal},
		{name: "forwarding disabled", opt: sshtest.Options{NoStreamLocal: true, DialStdioSocket: sock},
			wantMode: connection.DockerViaDialStdio},
		{name: "socket elsewhere (rootless)", opt: sshtest.Options{DialStdioSocket: sock},
			wantMode: connection.DockerViaDialStdio},
		{name: "no permission", opt: sshtest.Options{NoStreamLocal: true,
			DialStdioError: "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock"},
			wantErr: "permission denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHome(t)
			tt.opt.Authorized = h.auth
			srv := sshtest.Start(t, tt.opt)
			h.trust(srv.Addr(), srv.HostKey)
			c, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), h.opts())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			d := c.DockerDialer("/var/run/docker.sock")
			err = ping(t, d)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.Mode() != tt.wantMode {
				t.Errorf("mode %q, want %q", d.Mode(), tt.wantMode)
			}
			if err := ping(t, d); err != nil { // second dial reuses the mode
				t.Fatal(err)
			}
			for _, cmd := range srv.Commands() {
				if cmd != `'docker' 'system' 'dial-stdio'` {
					t.Errorf("non-allowlisted command ran: %q", cmd)
				}
			}
		})
	}
}

func TestProxyJump(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	sock := fakeDocker(t)
	target := sshtest.Start(t, sshtest.Options{Authorized: h.auth, Sockets: map[string]string{"/var/run/docker.sock": sock}})
	jump := sshtest.Start(t, sshtest.Options{Authorized: h.auth})
	h.trust(target.Addr(), target.HostKey)
	h.trust(jump.Addr(), jump.HostKey)
	th, tp, _ := net.SplitHostPort(target.Addr())
	jh, jp, _ := net.SplitHostPort(jump.Addr())
	h.config(fmt.Sprintf("Host app\n  HostName %s\n  Port %s\n  User deploy\n  ProxyJump bastion\nHost bastion\n  HostName %s\n  Port %s\n  User jumper\n", th, tp, jh, jp))

	c, err := connection.DialSSH(ctx(t), "app", h.opts())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := ping(t, c.DockerDialer("/var/run/docker.sock")); err != nil {
		t.Fatal(err)
	}
	if got := jump.Channels(); len(got) != 1 || got[0] != "tcpip "+target.Addr() {
		t.Errorf("jump host channels %v, want one tcpip to the target", got)
	}
	if !strings.Contains(c.Describe().Description, "via bastion") {
		t.Errorf("describe %q", c.Describe().Description)
	}
}

func TestSSHRun(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	srv := sshtest.Start(t, sshtest.Options{Authorized: h.auth, Exec: map[string]sshtest.ExecResult{
		`'env' 'LC_ALL=C' 'cat' '/proc/loadavg'`: {Stdout: "0.52 0.61 0.70 1/123 4567\n"},
		`'env' 'LC_ALL=C' 'grep' '-H' '' '/proc/pressure/cpu' '/proc/pressure/memory' '/proc/pressure/io'`: {
			Stdout: "/proc/pressure/cpu:some avg10=0.00 avg60=0.00 avg300=0.00 total=1\n", Stderr: "grep: /proc/pressure/io: No such file\n", Exit: 2},
	}})
	h.trust(srv.Addr(), srv.HostKey)
	c, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), h.opts())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	res, err := c.Run(ctx(t), connection.CmdLoadavg)
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "0.52 0.61 0.70 1/123 4567\n" {
		t.Fatalf("loadavg: %+v %v", res, err)
	}
	res, err = c.Run(ctx(t), connection.CmdPressure)
	if err != nil || res.ExitCode != 2 || !strings.Contains(string(res.Stderr), "No such file") || len(res.Stdout) == 0 {
		t.Fatalf("partial success must keep stdout, stderr and exit code: %+v %v", res, err)
	}
	if _, err := c.Run(ctx(t), connection.CmdNproc); !errors.Is(err, connection.ErrCommandNotFound) {
		t.Fatalf("missing program: %v", err)
	}
	if _, err := c.Run(ctx(t), connection.CmdJournalErrors, "1; reboot", "5"); err == nil {
		t.Fatal("bad argument reached the server")
	}
	for _, cmd := range srv.Commands() {
		if strings.Contains(cmd, "reboot") {
			t.Fatalf("injected command ran: %s", cmd)
		}
	}
}

// TestSSHTCPDeadlines: direct-tcpip channels do not support deadlines in
// x/crypto/ssh; database clients set them on every request, so the SSH
// connection must emulate them (seen on a real server: Redis checks failed
// with "ssh: tcpChan: deadline not supported").
func TestSSHTCPDeadlines(t *testing.T) {
	t.Parallel()
	h := newHome(t)
	srv := sshtest.Start(t, sshtest.Options{Authorized: h.auth})
	o := h.opts()
	o.AcceptNewHost = true
	c, err := connection.DialSSH(ctx(t), "me@"+srv.Addr(), o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// A server that accepts and never answers.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { nc.Close() })
		}
	}()

	nc, err := c.DialContext(ctx(t), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if err := nc.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline over SSH: %v", err)
	}
	if _, err := nc.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read from a silent server: %v, want deadline exceeded", err)
	}
}
