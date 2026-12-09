package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func ssh(name, host string) model.Target {
	return model.Target{Name: name, Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: host}}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	f, err := Load(path)
	if err != nil || len(f.Targets) != 0 {
		t.Fatalf("missing file: %v %v", f, err)
	}
	if err := f.Add(ssh("prod", "deploy@prod")); err != nil {
		t.Fatal(err)
	}
	if err := f.Add(ssh("prod", "x")); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate: %v", err)
	}
	if err := f.Add(ssh("local", "x")); err == nil {
		t.Error(`"local" must be reserved`)
	}
	if err := f.Add(ssh("bad name", "x")); err == nil {
		t.Error("invalid name accepted")
	}
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	g, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := g.Find("prod"); !ok || got.Connection.Host != "deploy@prod" {
		t.Fatalf("reloaded %+v", g)
	}
	if err := g.Remove("prod"); err != nil || len(g.Targets) != 0 {
		t.Fatalf("remove: %v %+v", err, g)
	}
	if err := g.Remove("prod"); err == nil {
		t.Error("removing a missing target must fail")
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"unknown field": "targets:\n  - name: a\n    hostname: h, connection: {type: ssh, host: h}\n",
		"missing host":  "targets:\n  - name: a\n    connection: {type: ssh}\n",
		"duplicate":     "targets:\n  - {name: a, connection: {type: local}}\n  - {name: a, connection: {type: local}}\n",
	} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	empty := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(empty, nil, 0o600)
	if _, err := Load(empty); err != nil {
		t.Errorf("empty file: %v", err)
	}
}

func TestPath(t *testing.T) {
	t.Parallel()
	env := func(v string) func(string) string { return func(string) string { return v } }
	if got := Path(env("/x"), "/home/u"); got != "/x/stackdoctor/config.yaml" {
		t.Error(got)
	}
	if got := Path(env(""), "/home/u"); got != "/home/u/.config/stackdoctor/config.yaml" {
		t.Error(got)
	}
}
