package connection

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHOptions configure DialSSH.
type SSHOptions struct {
	Env SSHEnv
	// AcceptNewHost records the key of a host that is not in known_hosts yet
	// (like ssh -o StrictHostKeyChecking=accept-new). A changed key is always
	// refused.
	AcceptNewHost bool
	// DialTCP opens the first hop; nil means net.Dialer. Tests replace it.
	DialTCP func(ctx context.Context, addr string) (net.Conn, error)
}

// UnknownHostError means the host key is not in any known_hosts file.
type UnknownHostError struct {
	Host, KeyType, Fingerprint string
}

func (e *UnknownHostError) Error() string {
	return fmt.Sprintf("host key for %s is not in known_hosts (%s %s). Verify the fingerprint with the server's administrator, "+
		"then connect once with `ssh` to record it or rerun with --accept-new-host", e.Host, e.KeyType, e.Fingerprint)
}

// HostKeyChangedError means known_hosts has a different key for the host.
// It may be a reinstalled server or a man-in-the-middle; it is never accepted
// automatically.
type HostKeyChangedError struct {
	Host, KeyType, Fingerprint, KnownAt string
}

func (e *HostKeyChangedError) Error() string {
	return fmt.Sprintf("HOST KEY FOR %s HAS CHANGED: the server offered %s %s, which does not match %s. "+
		"This can mean a man-in-the-middle attack. Refusing to connect; if the change is expected, "+
		"remove the old entry with `ssh-keygen -R <host>` and verify the new fingerprint", e.Host, e.KeyType, e.Fingerprint, e.KnownAt)
}

// SSH is a connection to a target over SSH. Channels (forwarded sockets,
// commands) are multiplexed over one client connection.
type SSH struct {
	client *ssh.Client
	jumps  []*ssh.Client // closed after client, in reverse order
	dest   SSHDestination
	// Notes are non-fatal remarks from connecting, e.g. skipped encrypted keys.
	Notes []string
}

var _ Conn = (*SSH)(nil)

// DialSSH connects to spec (alias, user@host[:port] or ssh://…), verifying the
// host key against known_hosts and authenticating with ssh-agent and the
// configured identity files. Passwords are never used.
func DialSSH(ctx context.Context, spec string, opt SSHOptions) (*SSH, error) {
	dest, err := ResolveSSH(opt.Env, spec)
	if err != nil {
		return nil, err
	}
	s := &SSH{dest: dest}
	var via *ssh.Client
	if dest.ProxyJump != "" {
		for _, hop := range strings.Split(dest.ProxyJump, ",") {
			hd, err := ResolveSSH(opt.Env, hop)
			if err != nil {
				_ = s.Close()
				return nil, fmt.Errorf("proxy jump %s: %w", hop, err)
			}
			if hd.ProxyJump != "" && hd.ProxyJump != dest.ProxyJump {
				_ = s.Close()
				return nil, fmt.Errorf("proxy jump %s has its own ProxyJump; list all hops in one ProxyJump instead", hop)
			}
			c, notes, err := dialHop(ctx, via, hd, opt)
			s.Notes = append(s.Notes, notes...)
			if err != nil {
				_ = s.Close()
				return nil, withNotes(fmt.Errorf("proxy jump %s: %w", hd, err), s.Notes)
			}
			s.jumps = append(s.jumps, c)
			via = c
		}
	}
	c, notes, err := dialHop(ctx, via, dest, opt)
	s.Notes = append(s.Notes, notes...)
	if err != nil {
		_ = s.Close()
		return nil, withNotes(fmt.Errorf("ssh %s: %w", dest, err), s.Notes)
	}
	s.client = c
	return s, nil
}

// withNotes adds connection notes (skipped keys, unreachable agent) to an
// error; they usually explain an authentication failure.
func withNotes(err error, notes []string) error {
	if len(notes) == 0 {
		return err
	}
	return fmt.Errorf("%w (%s)", err, strings.Join(notes, "; "))
}

func dialHop(ctx context.Context, via *ssh.Client, d SSHDestination, opt SSHOptions) (*ssh.Client, []string, error) {
	hostKey, algos, err := hostKeyCheck(d, opt.AcceptNewHost)
	if err != nil {
		return nil, nil, err
	}
	auth, notes, closeAgent := authMethods(d, opt.Env)
	defer closeAgent()
	if len(auth) == 0 {
		return nil, notes, errors.New("no SSH credentials: start ssh-agent and add a key (ssh-add), or set IdentityFile in ~/.ssh/config")
	}
	cfg := &ssh.ClientConfig{
		User:              d.User,
		Auth:              auth,
		HostKeyCallback:   hostKey,
		HostKeyAlgorithms: algos,
		Timeout:           10 * time.Second,
		ClientVersion:     "SSH-2.0-Causewalk",
	}

	var raw net.Conn
	switch {
	case via != nil:
		raw, err = via.DialContext(ctx, "tcp", d.Addr())
	case opt.DialTCP != nil:
		raw, err = opt.DialTCP(ctx, d.Addr())
	default:
		var nd net.Dialer
		raw, err = nd.DialContext(ctx, "tcp", d.Addr())
	}
	if err != nil {
		// Credentials were never offered: notes about keys would mislead.
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	// The handshake has no context parameter; bound it with a deadline.
	deadline := time.Now().Add(cfg.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	cc, chans, reqs, err := ssh.NewClientConn(raw, d.Addr(), cfg)
	stop()
	if err != nil {
		_ = raw.Close()
		return nil, notes, explainHandshake(err)
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), notes, nil
}

func explainHandshake(err error) error {
	var unknown *UnknownHostError
	var changed *HostKeyChangedError
	if errors.As(err, &unknown) {
		return unknown
	}
	if errors.As(err, &changed) {
		return changed
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return fmt.Errorf("authentication failed: no key from ssh-agent or IdentityFile was accepted (passwords are not supported): %w", err)
	}
	return fmt.Errorf("handshake: %w", err)
}

// probeKey is a throwaway key used to ask known_hosts which key types it has
// for a host, so the client offers those algorithms first.
var probeKey = sync.OnceValue(func() ssh.PublicKey {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil
	}
	return k
})

// hostKeyCheck builds a callback that enforces known_hosts.
func hostKeyCheck(d SSHDestination, acceptNew bool) (ssh.HostKeyCallback, []string, error) {
	var files []string
	for _, f := range d.KnownHostsFiles {
		if _, err := os.Stat(f); err == nil {
			files = append(files, f)
		}
	}
	var db ssh.HostKeyCallback
	if len(files) > 0 {
		cb, err := knownhosts.New(files...)
		if err != nil {
			return nil, nil, fmt.Errorf("read known_hosts: %w", err)
		}
		db = cb
	}
	addr := d.Addr()
	remote := &net.TCPAddr{IP: net.IPv4zero}

	// Which key types does known_hosts hold for this host?
	var algos []string
	if db != nil && probeKey() != nil {
		var ke *knownhosts.KeyError
		if err := db(addr, remote, probeKey()); errors.As(err, &ke) {
			for _, k := range ke.Want {
				algos = append(algos, algorithmsFor(k.Key.Type())...)
			}
		}
	}

	cb := func(hostname string, r net.Addr, key ssh.PublicKey) error {
		if db != nil {
			err := db(hostname, r, key)
			if err == nil {
				return nil
			}
			var ke *knownhosts.KeyError
			if !errors.As(err, &ke) {
				return err // revoked key etc.
			}
			if len(ke.Want) > 0 {
				w := ke.Want[0]
				return &HostKeyChangedError{
					Host: hostname, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key),
					KnownAt: fmt.Sprintf("%s:%d", w.Filename, w.Line),
				}
			}
		}
		if !acceptNew {
			return &UnknownHostError{Host: hostname, KeyType: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
		}
		return recordHostKey(d.KnownHostsFiles[0], hostname, key)
	}
	return cb, algos, nil
}

func algorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// recordHostKey appends a host key to known_hosts. This writes to the local
// machine only, and only with --accept-new-host.
func recordHostKey(file, hostname string, key ssh.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return fmt.Errorf("record host key: %w", err)
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // the user's known_hosts
	if err != nil {
		return fmt.Errorf("record host key: %w", err)
	}
	defer f.Close()
	line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
	if _, err := f.WriteString(line + "\n"); err != nil {
		return fmt.Errorf("record host key: %w", err)
	}
	return nil
}

// authMethods collects ssh-agent keys and unencrypted identity files.
// Encrypted keys are skipped with a note: Causewalk never asks for or stores
// passphrases; load such keys into ssh-agent instead.
func authMethods(d SSHDestination, env SSHEnv) ([]ssh.AuthMethod, []string, func()) {
	var (
		signers []ssh.Signer
		notes   []string
		closer  = func() {}
	)
	sock := d.IdentityAgent
	if sock == "" || sock == "SSH_AUTH_SOCK" {
		if env.Getenv != nil {
			sock = env.Getenv("SSH_AUTH_SOCK")
		}
	}
	var agentSigners func() ([]ssh.Signer, error)
	if sock != "" && sock != "none" {
		if c, err := net.Dial("unix", sock); err == nil {
			ac := agent.NewClient(c)
			agentSigners = ac.Signers
			closer = func() { _ = c.Close() }
		} else {
			notes = append(notes, fmt.Sprintf("ssh-agent at %s is not reachable: %v", sock, err))
		}
	}

	files := d.IdentityFiles
	explicit := len(files) > 0
	if !explicit {
		for _, n := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			files = append(files, filepath.Join(env.Home, ".ssh", n))
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // identity file from ~/.ssh/config or the OpenSSH defaults
		if err != nil {
			if explicit || !errors.Is(err, fs.ErrNotExist) {
				notes = append(notes, fmt.Sprintf("identity file %s: %v", f, err))
			}
			continue
		}
		sg, err := ssh.ParsePrivateKey(b)
		var pm *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &pm):
			notes = append(notes, fmt.Sprintf("identity file %s is encrypted and was skipped; add it to ssh-agent with `ssh-add %s`", f, f))
		case err != nil:
			notes = append(notes, fmt.Sprintf("identity file %s: %v", f, err))
		default:
			signers = append(signers, sg)
		}
	}

	var methods []ssh.AuthMethod
	if agentSigners != nil || len(signers) > 0 {
		methods = append(methods, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			var all []ssh.Signer
			if agentSigners != nil {
				if s, err := agentSigners(); err == nil {
					all = append(all, s...)
				}
			}
			return append(all, signers...), nil
		}))
	}
	return methods, notes, closer
}

// DialContext opens a channel from the target's point of view: a unix socket
// (direct-streamlocal) or a TCP address (direct-tcpip).
// SSH channels do not support deadlines; the returned connection emulates
// them (see deadlineConn) so clients relying on them cannot hang.
func (s *SSH) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := s.client.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return withDeadlines(c), nil
}

// Describe implements Conn.
func (s *SSH) Describe() Info {
	desc := "ssh " + s.dest.String()
	if s.dest.ProxyJump != "" {
		desc += " via " + s.dest.ProxyJump
	}
	return Info{Type: "ssh", Description: desc}
}

// Close implements Conn.
func (s *SSH) Close() error {
	var err error
	if s.client != nil {
		err = s.client.Close()
	}
	for i := len(s.jumps) - 1; i >= 0; i-- {
		_ = s.jumps[i].Close()
	}
	return err
}
