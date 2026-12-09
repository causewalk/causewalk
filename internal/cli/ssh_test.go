package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/connection/sshtest"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker/dockertest"
)

// sshFixture is a remote host (test SSH server in front of a fake Docker
// daemon) and a local home with a key and an ~/.ssh/config alias "app".
type sshFixture struct {
	srv  *sshtest.Server
	home string
	deps deps
}

func newSSHFixture(t *testing.T, trusted bool) *sshFixture {
	t.Helper()
	return newSSHFixtureExec(t, trusted, nil)
}

// newSSHFixtureExec also answers allowlisted commands (Linux host facts).
func newSSHFixtureExec(t *testing.T, trusted bool, exec map[string]sshtest.ExecResult) *sshFixture {
	t.Helper()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "r1", Name: "shop-api-1", Image: "acme/api:2", Status: "running", Labels: compose("shop", "api", "1")})
	d.Add(dockertest.Fixture{ID: "r2", Name: "shop-redis-1", Image: "redis:7", Status: "restarting", ExitCode: 1, Restarts: 9,
		Labels: compose("shop", "redis", "1")})

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), string(pem.EncodeToMemory(block)))
	signer, _ := ssh.NewSignerFromKey(priv)

	srv := sshtest.Start(t, sshtest.Options{
		Authorized: []ssh.PublicKey{signer.PublicKey()},
		Sockets:    map[string]string{"/var/run/docker.sock": strings.TrimPrefix(d.Host(), "unix://")},
		Exec:       exec,
	})
	host, port, _ := net.SplitHostPort(srv.Addr())
	write(t, filepath.Join(home, ".ssh", "config"), fmt.Sprintf("Host app\n  HostName %s\n  Port %s\n  User deploy\n", host, port))
	if trusted {
		write(t, filepath.Join(home, ".ssh", "known_hosts"),
			knownhosts.Line([]string{knownhosts.Normalize(srv.Addr())}, srv.HostKey)+"\n")
	}

	dd := testDeps("unix:///nonexistent/docker.sock") // the local daemon must not be used
	dd.sshEnv = func() (connection.SSHEnv, error) {
		return connection.SSHEnv{Home: home, LocalUser: "tester", Getenv: func(string) string { return "" }}, nil
	}
	cfg := filepath.Join(home, ".config", "stackdoctor", "config.yaml")
	dd.configPath = func() (string, error) { return cfg, nil }
	return &sshFixture{srv: srv, home: home, deps: dd}
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanOverSSHAlias(t *testing.T) {
	t.Parallel()
	fx := newSSHFixture(t, true)
	var out, errOut bytes.Buffer
	code := runWith([]string{"scan", "-t", "app", "--color", "never"}, &out, &errOut, fx.deps)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"Target: app", "Connected via: ssh deploy@" + fx.srv.Addr() + " (socket forwarding) → unix:///var/run/docker.sock",
		"Discovered 2 containers", "redis"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	for _, c := range fx.srv.Commands() {
		if strings.Contains(c, "dial-stdio") {
			t.Errorf("dial-stdio must not run when socket forwarding works")
		}
	}

	// diagnose finds the restart loop on the remote host
	out.Reset()
	code = runWith([]string{"diagnose", "-t", "app", "-o", "json"}, &out, &errOut, fx.deps)
	if code != ExitOK && code != ExitFindings {
		t.Fatalf("diagnose exit %d\n%s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"rule_id": "docker.restart-loop"`) || !strings.Contains(out.String(), `"via": "ssh deploy@`) {
		t.Errorf("diagnose JSON lacks the remote finding or via:\n%s", out.String())
	}
}

func TestScanOverSSHRefusesUnknownHost(t *testing.T) {
	t.Parallel()
	fx := newSSHFixture(t, false)
	var out, errOut bytes.Buffer
	code := runWith([]string{"scan", "-t", "app", "--color", "never"}, &out, &errOut, fx.deps)
	if code != ExitConnection {
		t.Fatalf("exit %d, want %d\n%s%s", code, ExitConnection, out.String(), errOut.String())
	}
	fp := ssh.FingerprintSHA256(fx.srv.HostKey)
	if all := out.String() + errOut.String(); !strings.Contains(all, fp) || !strings.Contains(all, "not in known_hosts") {
		t.Errorf("output must show the fingerprint %s:\n%s", fp, all)
	}
	if _, err := os.Stat(filepath.Join(fx.home, ".ssh", "known_hosts")); err == nil {
		t.Error("known_hosts written without --accept-new-host")
	}

	out.Reset()
	code = runWith([]string{"scan", "-t", "app", "--accept-new-host"}, &out, &errOut, fx.deps)
	if code != ExitOK {
		t.Fatalf("with --accept-new-host: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	b, _ := os.ReadFile(filepath.Join(fx.home, ".ssh", "known_hosts"))
	if !strings.Contains(string(b), knownhosts.Normalize(fx.srv.Addr())) {
		t.Errorf("known_hosts not recorded: %q", b)
	}
}

func TestTargetAddListRemove(t *testing.T) {
	t.Parallel()
	fx := newSSHFixture(t, true)
	run := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := runWith(args, &out, &errOut, fx.deps)
		return code, out.String() + errOut.String()
	}
	if code, o := run("target", "list"); code != ExitOK || !strings.Contains(o, "No saved targets") {
		t.Fatalf("empty list: %d %s", code, o)
	}
	if code, o := run("target", "add", "shop", "--ssh", "app"); code != ExitOK || !strings.Contains(o, "resolves to deploy@"+fx.srv.Addr()) {
		t.Fatalf("add: %d %s", code, o)
	}
	for _, bad := range [][]string{
		{"target", "add", "shop", "--ssh", "app"},            // duplicate
		{"target", "add", "x", "--ssh", "-oProxyCommand=sh"}, // option injection
		{"target", "add", "x"},                               // no destination
		{"target", "add", "bad name", "--ssh", "app"},
	} {
		if code, o := run(bad...); code != ExitUsage {
			t.Errorf("%v: exit %d, want usage error\n%s", bad, code, o)
		}
	}
	if code, o := run("target", "list"); code != ExitOK || !strings.Contains(o, "shop") || !strings.Contains(o, "deploy@"+fx.srv.Addr()) {
		t.Fatalf("list: %d %s", code, o)
	}
	if code, o := run("scan", "-t", "shop", "--color", "never"); code != ExitOK || !strings.Contains(o, "Target: shop") {
		t.Fatalf("scan saved target: %d %s", code, o)
	}
	if code, o := run("target", "remove", "shop"); code != ExitOK {
		t.Fatalf("remove: %d %s", code, o)
	}
	if code, _ := run("target", "remove", "shop"); code != ExitUsage {
		t.Error("removing twice must be a usage error")
	}
}

func TestSSHDockerHostBecomesSSHTarget(t *testing.T) {
	t.Parallel()
	fx := newSSHFixture(t, true)
	dd := fx.deps
	host := testDeps("ssh://app")
	dd.dockerE = host.dockerE
	var out, errOut bytes.Buffer
	code := runWith([]string{"scan", "--color", "never"}, &out, &errOut, dd)
	if code != ExitOK || !strings.Contains(out.String(), "Discovered 2 containers") {
		t.Fatalf("DOCKER_HOST=ssh://app: exit %d\n%s%s", code, out.String(), errOut.String())
	}
}

func TestTargetFlagValidation(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"scan", "-t", "app", "--context", "colima"},
		{"scan", "-t", "app", "-t", "app"},
		{"scan", "-t", "-oProxyCommand=sh"},
		{"scan", "-t", "host;id"},
	} {
		var out, errOut bytes.Buffer
		if code := runWith(args, &out, &errOut, testDeps("unix:///x")); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d\n%s", args, code, ExitUsage, errOut.String())
		}
	}
}
