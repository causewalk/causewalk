package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/internal/config"
)

// The plugin commands never execute the plugin: the executable here is not
// even a program.
func TestPluginTrustListUntrust(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	cfg := filepath.Join(base, "config.yaml")
	dir := filepath.Join(config.PluginsDir(cfg), "memcached")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("plugin.yaml", "name: memcached\nversion: 0.1.0\ndescription: Example.\nexecutable: run-me\ndial_ports: [11211]\n", 0o600)
	write("run-me", "not a program\n", 0o700)

	d := testDeps("")
	d.configPath = func() (string, error) { return cfg, nil }
	exec := func(stdin string, args ...string) (string, error) {
		var out, errOut bytes.Buffer
		c := newRootCmd(&out, &errOut, d)
		c.SetIn(strings.NewReader(stdin))
		c.SetArgs(args)
		err := c.Execute()
		return out.String() + errOut.String(), err
	}

	out, err := exec("", "plugin", "list")
	if err != nil || !strings.Contains(out, "untrusted") || !strings.Contains(out, "causewalk plugin trust memcached") {
		t.Fatalf("list before trust: %v\n%s", err, out)
	}
	if out, err := exec("", "plugin", "trust", "memcached"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("trust without a terminal must need --yes: %v\n%s", err, out)
	}

	d.interactive = func() bool { return true }
	out, err = exec("n\n", "plugin", "trust", "memcached")
	if err != nil || !strings.Contains(out, "Not trusted.") || !strings.Contains(out, "open TCP connections to these ports of discovered services: [11211]") {
		t.Fatalf("declined trust: %v\n%s", err, out)
	}
	out, err = exec("y\n", "plugin", "trust", "memcached")
	if err != nil || !strings.Contains(out, "Trusted memcached") || !strings.Contains(out, "sha256:") {
		t.Fatalf("trust: %v\n%s", err, out)
	}
	f, err := config.Load(cfg)
	if err != nil || len(f.Plugins["memcached"].Digests) != 2 {
		t.Fatalf("config after trust: %+v %v", f.Plugins, err)
	}
	if out, _ := exec("", "plugin", "list", "-o", "json"); !strings.Contains(out, `"status": "trusted"`) {
		t.Fatalf("list after trust:\n%s", out)
	}

	write("run-me", "replaced\n", 0o700)
	if out, _ := exec("", "plugin", "list"); !strings.Contains(out, "changed") {
		t.Fatalf("list after change:\n%s", out)
	}

	if out, err := exec("", "plugin", "untrust", "memcached"); err != nil || !strings.Contains(out, "no longer trusted") {
		t.Fatalf("untrust: %v\n%s", err, out)
	}
	if _, err := exec("", "plugin", "untrust", "memcached"); err == nil {
		t.Fatal("untrusting twice must fail")
	}
	if _, err := exec("", "plugin", "trust", "nope"); err == nil {
		t.Fatal("trusting a missing plugin must fail")
	}
}
