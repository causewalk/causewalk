package plugin_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/plugin"
)

var now = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)

// install builds the Go package pkg into a plugin directory with manifest.
func install(t *testing.T, root, name, pkg, manifest string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a plugin binary")
	}
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "causewalk-plugin-"+name), pkg).CombinedOutput()
	if err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFile), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
}

func trusted(t *testing.T, root, name string) plugin.Installed {
	t.Helper()
	in, err := plugin.Find(root, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := in.Trust(now)
	if err != nil {
		t.Fatal(err)
	}
	in, err = plugin.Find(root, name, map[string]config.TrustedPlugin{name: rec})
	if err != nil || in.Status != plugin.StatusTrusted {
		t.Fatalf("status %s (%s), err %v", in.Status, in.Reason, err)
	}
	return in
}

// fakeMemcached answers "stats" like memcached 1.6 at its connection limit.
func fakeMemcached(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				if strings.TrimSpace(line) != "stats" {
					_, _ = c.Write([]byte("ERROR\r\n"))
					return
				}
				_, _ = c.Write([]byte("STAT pid 1\r\nSTAT version 1.6.29\r\nSTAT curr_connections 4\r\nSTAT max_connections 4\r\n" +
					"STAT listen_disabled_num 3\r\nSTAT rejected_connections 3\r\nSTAT evictions 0\r\nSTAT bytes 100\r\nSTAT limit_maxbytes 67108864\r\nEND\r\n"))
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func container(t *testing.T, name, image string, hostPort int, labels map[string]string) (model.Service, []model.Observation) {
	t.Helper()
	id := model.MustServiceID("local", model.KindContainer, name)
	svc := model.Service{ID: id, Target: "local", Name: name, Kind: model.KindContainer, Type: "memcached", Image: image, Labels: labels}
	st := model.ContainerState{Status: "running", Running: true,
		Ports: []model.PortMapping{{ContainerPort: 11211, Protocol: "tcp", HostIP: "127.0.0.1", HostPort: uint16(hostPort)}}}
	o1, err := model.NewObservation("local", "docker", model.ObsContainerState, id, now, st)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := model.NewObservation("local", "docker", model.ObsContainerNetwork, id, now, model.ContainerNetwork{Mode: "bridge"})
	if err != nil {
		t.Fatal(err)
	}
	return svc, []model.Observation{o1, o2}
}

var target = model.Target{Name: "local", Connection: model.ConnectionSpec{Type: model.ConnLocal}}

// The example plugin, built and run through the host: it reaches the fake
// memcached only through host.dial and its finding becomes a real finding.
func TestExamplePluginEndToEnd(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	install(t, root, "memcached", "../../examples/plugins/memcached", mustRead(t, "../../examples/plugins/memcached/plugin.yaml"))
	in := trusted(t, root, "memcached")
	port := fakeMemcached(t)
	svc, obs := container(t, "shop-cache-1", "memcached:1.6-alpine", port, nil)

	p := plugin.NewProvider(in, "test", func() time.Time { return now })
	ok, gaps, err := p.Applies(context.Background(), target, connection.NewLocal())
	if !ok || len(gaps) != 0 || err != nil {
		t.Fatalf("Applies: %v %v %v", ok, gaps, err)
	}
	got, gaps, err := p.Enrich(context.Background(), target, connection.NewLocal(), []model.Service{svc}, obs, discovery.CollectOptions{Window: 30 * time.Minute})
	if err != nil || len(gaps) != 0 {
		t.Fatalf("Enrich: gaps %v err %v", gaps, err)
	}
	kinds := map[string]int{}
	for _, o := range got {
		kinds[o.Kind]++
		if o.Provider != "memcached" || o.Target != "local" || o.Service != svc.ID {
			t.Errorf("observation not attributed: %+v", o)
		}
	}
	if kinds["memcached.stats"] != 1 || kinds[model.ObsPluginFinding] != 1 {
		t.Fatalf("observations %v", kinds)
	}

	eng, err := diagnostics.New(nil, plugin.Detectors()...)
	if err != nil {
		t.Fatal(err)
	}
	fs := eng.Diagnose(diagnostics.Input{Services: []model.Service{svc}, Observations: append(obs, got...)})
	if len(fs) != 1 || fs[0].RuleID != "memcached.connection-limit" || fs[0].Severity != model.SeverityError || !fs[0].RootCause {
		t.Fatalf("findings %+v", fs)
	}
	if !strings.Contains(fs[0].Evidence[0].Text, "listen_disabled_num 3") {
		t.Errorf("evidence %+v", fs[0].Evidence)
	}
}

const rogueManifest = `name: rogue
version: 0.0.1
executable: causewalk-plugin-rogue
commands: [linux.uptime]
dial_ports: [11211]
observations: [container.state]
`

// A plugin that tries what its manifest does not allow is refused at each
// step, and what it returns outside its namespace is dropped.
func TestBrokerRefusesUndeclaredAccess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	install(t, root, "rogue", "./testdata/rogue", rogueManifest)
	in := trusted(t, root, "rogue")
	svc, obs := container(t, "app", "acme/app:1", 1, map[string]string{"causewalk.note": "postgres://app:Hunter2x@db:5432/app"})

	p := plugin.NewProvider(in, "test", func() time.Time { return now })
	got, gaps, err := p.Enrich(context.Background(), target, connection.NewLocal(), []model.Service{svc}, obs, discovery.CollectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, g := range gaps {
		if g.Provider != "rogue" || g.Target != "local" {
			t.Errorf("gap not attributed: %+v", g)
		}
		reasons[g.Check] = g.Reason
	}
	for check, want := range map[string]string{
		"undeclared-command": `command "linux.meminfo" is not declared`,
		"not-allowlisted":    `command "rm" is not declared`,
		"undeclared-port":    "port 22 is not declared",
		"unknown-service":    `unknown service "elsewhere/container/db"`,
		"plugin":             "kind container.state",
	} {
		if !strings.Contains(reasons[check], want) {
			t.Errorf("gap %s = %q, want it to contain %q", check, reasons[check], want)
		}
	}
	if !strings.Contains(reasons["plugin"], "unknown service local/container/ghost") {
		t.Errorf("ghost service not reported: %q", reasons["plugin"])
	}
	if strings.Contains(reasons["label"], "Hunter2x") || !strings.Contains(reasons["label"], "****") {
		t.Errorf("plugin received an unredacted label: %q", reasons["label"])
	}
	var kinds []string
	for _, o := range got {
		kinds = append(kinds, o.Kind)
	}
	if strings.Join(kinds, ",") != "rogue.ok,"+model.ObsPluginFinding {
		t.Fatalf("kept observations %v", kinds)
	}
	eng, err := diagnostics.New(nil, plugin.Detectors()...)
	if err != nil {
		t.Fatal(err)
	}
	if fs := eng.Diagnose(diagnostics.Input{Services: []model.Service{svc}, Observations: got}); len(fs) != 0 {
		t.Errorf("spoofed finding was accepted: %+v", fs)
	}
}

// Untrusted, changed and unsafe plugins never start; each says why.
func TestOnlyTrustedPluginsRun(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	install(t, root, "rogue", "./testdata/rogue", rogueManifest)
	in, err := plugin.Find(root, "rogue", nil)
	if err != nil || in.Status != plugin.StatusUntrusted {
		t.Fatalf("status %s err %v", in.Status, err)
	}
	rec, err := in.Trust(now)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]config.TrustedPlugin{"rogue": rec}

	ok, gaps, _ := plugin.NewProvider(in, "test", time.Now).Applies(context.Background(), target, nil)
	if ok || len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "causewalk plugin trust rogue") {
		t.Errorf("untrusted plugin: ok %v gaps %v", ok, gaps)
	}

	// A changed manifest (e.g. a new capability) needs trust again.
	if err := os.WriteFile(filepath.Join(root, "rogue", plugin.ManifestFile), []byte(rogueManifest+"# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if in, _ := plugin.Find(root, "rogue", trust); in.Status != plugin.StatusChanged {
		t.Errorf("changed manifest: %s", in.Status)
	}

	// The digest is checked again right before exec.
	in.Status = plugin.StatusTrusted
	in.Digests = rec.Digests
	_, gaps, _ = plugin.NewProvider(in, "test", time.Now).Enrich(context.Background(), target, connection.NewLocal(), nil, nil, discovery.CollectOptions{})
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "changed since it was trusted") {
		t.Errorf("exec-time check: %v", gaps)
	}

	if err := os.Chmod(filepath.Join(root, "rogue"), 0o777); err != nil {
		t.Fatal(err)
	}
	if in, _ := plugin.Find(root, "rogue", trust); in.Status != plugin.StatusInvalid || !strings.Contains(in.Reason, "writable by group or others") {
		t.Errorf("world-writable dir: %s %s", in.Status, in.Reason)
	}
}

func TestManifestValidation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ yaml, want string }{
		{"name: docker\nexecutable: x\n", "reserved"},
		{"name: Bad\nexecutable: x\n", "lower-case"},
		{"name: ok-one\nexecutable: ../x\n", "file name"},
		{"name: ok-one\nexecutable: x\ncommands: [rm]\n", "not an allowlisted"},
		{"name: ok-one\nexecutable: x\ndial_ports: [70000]\n", "out of range"},
		{"name: ok-one\nexecutable: x\nshell: true\n", "not found"},
		{"name: ok-one\n", "executable is required"},
	} {
		_, err := plugin.ParseManifest([]byte(tt.yaml))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: err %v, want %q", tt.yaml, err, tt.want)
		}
	}
	m, err := plugin.ParseManifest([]byte(mustRead(t, "../../examples/plugins/memcached/plugin.yaml")))
	if err != nil || fmt.Sprint(m.DialPorts) != "[11211]" {
		t.Fatalf("example manifest: %+v %v", m, err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
