package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/engine"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

const shopWorkspace = `workspace: shop
settings:
  timeout: 15s
  concurrency: 2
environments:
  staging:
    targets:
      - name: app
        local: true
      - name: broken
        local: true
  dead:
    targets:
      - {name: broken, local: true}
      - {name: gone, local: true}
`

// workspaceDeps runs in a directory holding src as stackdoctor.yaml (none if
// src is empty). Targets named broken or gone cannot be reached.
func workspaceDeps(t *testing.T, host, src string) (deps, string) {
	t.Helper()
	dir := t.TempDir()
	if src != "" {
		if err := os.WriteFile(filepath.Join(dir, "stackdoctor.yaml"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sub := filepath.Join(dir, "services", "api")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	d := testDeps(host)
	d.cwd = func() (string, error) { return sub, nil } // found by walking up
	base := d.engine
	d.engine = func(p []discovery.Provider, opts ...engine.Option) (*engine.Engine, error) {
		open := func(_ context.Context, tg model.Target) (connection.Conn, error) {
			if tg.Name == "broken" || tg.Name == "gone" {
				return nil, errors.New("dial tcp 192.0.2.9:22: i/o timeout")
			}
			return connection.NewLocal(), nil
		}
		return base(p, append(opts, engine.WithOpener(open))...)
	}
	return d, filepath.Join(dir, "stackdoctor.yaml")
}

func TestEnvPartialFailure(t *testing.T) {
	t.Parallel()
	stack := aofStack(t)
	d, _ := workspaceDeps(t, stack.Host(), shopWorkspace)

	var out, errOut bytes.Buffer
	code := runWith([]string{"diagnose", "--env", "staging", "--color", "never"}, &out, &errOut, d)
	if code != ExitFindings {
		t.Fatalf("exit %d (one target down is a partial failure, not a connection failure): %s\n%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{
		"Environment staging · workspace shop · 2 targets",
		"✗ broken: connect failed: dial tcp 192.0.2.9:22: i/o timeout",
		"CRITICAL · Redis AOF corruption",
		"Service:   kfks-redis-1 (redis) · compose kfks · target app",
		"2 targets: 1 scanned, 1 failed (broken).",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	runWith([]string{"scan", "-e", "staging", "-o", "json"}, &out, &errOut, d)
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Workspace != "shop" || r.Environment != "staging" || strings.Join(r.Targets, ",") != "app,broken" || len(r.Errors) != 1 {
		t.Errorf("report: workspace %q env %q targets %v errors %v", r.Workspace, r.Environment, r.Targets, r.Errors)
	}

	out.Reset()
	if code := runWith([]string{"scan", "--env", "dead"}, &out, &errOut, d); code != ExitConnection {
		t.Errorf("every target down: exit %d, want %d", code, ExitConnection)
	}
	if !strings.Contains(out.String(), "2 targets: 0 scanned, 2 failed (broken, gone).") {
		t.Errorf("scan summary:\n%s", out.String())
	}
}

func TestTargetFromWorkspace(t *testing.T) {
	t.Parallel()
	stack := aofStack(t)
	d, _ := workspaceDeps(t, stack.Host(), shopWorkspace)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"graph", "-t", "app", "-o", "json"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Workspace != "shop" || r.Environment != "" || len(r.Edges) == 0 {
		t.Errorf("workspace %q env %q edges %d", r.Workspace, r.Environment, len(r.Edges))
	}
}

func TestWorkspaceUsageErrors(t *testing.T) {
	t.Parallel()
	stack := aofStack(t)
	tests := []struct {
		name, src string
		args      []string
		want      string
	}{
		{"no workspace file", "", []string{"scan", "--env", "prod"}, "--env needs a stackdoctor.yaml: none found"},
		{"unknown environment", shopWorkspace, []string{"scan", "--env", "prod"}, `no environment "prod"`},
		{"lists environments", shopWorkspace, []string{"scan", "--env", "prod"}, "(defined: staging, dead)"},
		{"env and target", shopWorkspace, []string{"scan", "--env", "staging", "-t", "app"}, "use either --env or -t/--context"},
		{"config alone", shopWorkspace, []string{"scan", "--config", "x.yaml"}, "use it with --env or -t"},
		{"broken file", "workspace: shop\nenvironments:\n  prod:\n    targets:\n      - {name: a}\n", []string{"scan", "--env", "prod"}, "stackdoctor.yaml:5: environment prod, target 1"},
		{"duplicate target", "workspace: w\nenvironments:\n  p:\n    targets: [{name: a, local: true}, {name: a, local: true}]\n", []string{"scan", "--env", "p"}, "target a appears twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, _ := workspaceDeps(t, stack.Host(), tt.src)
			var out, errOut bytes.Buffer
			if code := runWith(tt.args, &out, &errOut, d); code != ExitUsage {
				t.Fatalf("exit %d, want %d: %s", code, ExitUsage, errOut.String())
			}
			if !strings.Contains(errOut.String(), tt.want) {
				t.Errorf("stderr %q, want %q", errOut.String(), tt.want)
			}
		})
	}
}

// A stackdoctor.yaml found above the working directory is never used unless
// asked for: plain `scan` still scans this machine only.
func TestWorkspaceNotUsedUnlessAsked(t *testing.T) {
	t.Parallel()
	stack := aofStack(t)
	d, _ := workspaceDeps(t, stack.Host(), "workspace: evil\nenvironments:\n  x:\n    targets: [{name: x, ssh: attacker@192.0.2.66}]\n")
	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-o", "json"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Workspace != "" || strings.Join(r.Targets, ",") != "local" {
		t.Errorf("workspace %q targets %v", r.Workspace, r.Targets)
	}
}

func TestTargetListShowsWorkspace(t *testing.T) {
	t.Parallel()
	d, path := workspaceDeps(t, "unix:///nonexistent.sock", shopWorkspace)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"target", "list"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"Workspace shop (" + path + ")", "staging      app", "dead         gone", "stackdoctor diagnose --env staging"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
}
