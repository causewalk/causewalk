package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

const sample = `# shop infrastructure
workspace: shop
settings:
  timeout: 20s
  concurrency: 2
environments:
  production:
    targets:
      - name: prod-app
        ssh: deploy@prod-app.example.internal
      - name: prod-db
        ssh: prod-db
        providers: [linux]
      - prod-cache          # saved target or ~/.ssh/config alias
  development:
    targets:
      - local: true
      - name: colima
        context: colima
`

func TestParseWorkspace(t *testing.T) {
	t.Parallel()
	w, err := ParseWorkspace("causewalk.yaml", []byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "shop" || w.Settings.Timeout.Std() != 20*time.Second || w.Settings.Concurrency != 2 {
		t.Errorf("workspace %+v", w)
	}
	if !w.Settings.ReadOnly || !w.Settings.RedactSecrets {
		t.Error("read-only and redaction cannot be turned off by a workspace file")
	}
	if got := strings.Join(w.EnvNames(), ","); got != "production,development" {
		t.Errorf("environments in file order: %s", got)
	}
	prod, _ := w.Env("production")
	if len(prod.Entries) != 3 {
		t.Fatalf("production entries %+v", prod.Entries)
	}
	if e := prod.Entries[1]; e.Target == nil || e.Target.Connection.Host != "prod-db" || e.Target.Providers[0] != "linux" || e.Target.Environment != "production" || e.Line != 11 {
		t.Errorf("prod-db entry %+v (line %d)", e.Target, e.Line)
	}
	if e := prod.Entries[2]; e.Target != nil || e.Ref != "prod-cache" {
		t.Errorf("reference entry %+v", e)
	}
	dev, _ := w.Env("development")
	if t0 := dev.Entries[0].Target; t0 == nil || t0.Name != "local" || t0.Connection.Type != model.ConnLocal {
		t.Errorf("local entry %+v", dev.Entries[0])
	}
	if t1 := dev.Entries[1].Target; t1.Connection.Type != model.ConnDockerContext || t1.Connection.Context != "colima" {
		t.Errorf("context entry %+v", t1)
	}
}

func TestParseWorkspaceErrors(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, src, want string }{
		{"empty", "", "file is empty"},
		{"no name", "environments: {a: {targets: [x]}}", "missing `workspace: <name>`"},
		{"bad name", "workspace: 'a b'\nenvironments: {a: {targets: [x]}}", "invalid workspace name"},
		{"no environments", "workspace: w", "no environments defined"},
		{"environments as list", "workspace: w\nenvironments:\n  - prod", "causewalk.yaml:3: environments must be a mapping"},
		{"unknown top-level key", "workspace: w\nservices: {}\nenvironments: {a: {targets: [x]}}", "field services not found"},
		{"read_only cannot be set", "workspace: w\nsettings:\n  read_only: false\nenvironments: {a: {targets: [x]}}", "field read_only not found"},
		{"timeout", "workspace: w\nsettings: {timeout: 1h}\nenvironments: {a: {targets: [x]}}", "settings.timeout"},
		{"concurrency", "workspace: w\nsettings: {concurrency: 0}\nenvironments: {a: {targets: [x]}}", "settings.concurrency 0"},
		{"empty environment", "workspace: w\nenvironments:\n  prod:\n    targets: []", "environment prod has no targets"},
		{"two connections", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - name: a\n        ssh: a\n        local: true", "causewalk.yaml:5: environment prod, target 1: set exactly one of ssh, context or local"},
		{"missing name", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - ssh: a", "missing name"},
		{"local reserved", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - {name: local, ssh: a}", `"local" is reserved`},
		{"unknown provider", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - {name: a, ssh: a, providers: [k8s]}", `unknown provider "k8s"`},
		{"unknown target key", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - {name: a, ssh: a, password: x}", "field password not found"},
		{"postgres password in plain text", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - {name: a, ssh: a, postgres: [{service: db, user: u, password: hunter2}]}", "password must be keyring://NAME"},
		{"postgres unknown key", "workspace: w\nenvironments:\n  prod:\n    targets:\n      - {name: a, ssh: a, postgres: [{service: db, user: u, host: x}]}", "field host not found"},
		{"duplicate environment", "workspace: w\nenvironments:\n  prod: {targets: [a]}\n  prod: {targets: [b]}", "environment prod is defined twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseWorkspace("causewalk.yaml", []byte(tt.src))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseWorkspacePostgres(t *testing.T) {
	t.Parallel()
	src := `workspace: w
environments:
  prod:
    targets:
      - name: db
        ssh: deploy@db
        providers: [docker, postgres, redis]
        postgres:
          - service: shop-db
            user: causewalk
            password: keyring://prod-pg
            sslmode: require
          - service: "*"
            user: monitor
        redis:
          - service: cache
            password: keyring://prod-redis
        services:
          - name: api-health
            type: http
            url: http://127.0.0.1:8080/actuator/health
            expect_status: [200]
`
	w, err := ParseWorkspace("causewalk.yaml", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	prod, _ := w.Env("prod")
	pg := prod.Entries[0].Target.Postgres
	if len(pg) != 2 || pg[0].Service != "shop-db" || pg[0].Password != "keyring://prod-pg" || pg[0].SSLMode != "require" || pg[1].Service != "*" {
		t.Errorf("postgres access %+v", pg)
	}
	if r := prod.Entries[0].Target.Redis; len(r) != 1 || r[0].Service != "cache" || r[0].Password != "keyring://prod-redis" {
		t.Errorf("redis access %+v", r)
	}
	if s := prod.Entries[0].Target.Services; len(s) != 1 || s[0].Name != "api-health" || s[0].ExpectStatus[0] != 200 {
		t.Errorf("services %+v", s)
	}
	if _, err := ParseWorkspace("causewalk.yaml", []byte(strings.Replace(src, "actuator/health", "health?api_key=abcdef0123456789abcdef", 1))); err == nil {
		t.Error("accepted a URL carrying a secret")
	}
}

func TestFindWorkspace(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := FindWorkspace(deep); err != nil || got != "" {
		// A causewalk.yaml above the temp dir would make this flaky; there is none in CI.
		t.Skipf("found %q above the temp dir (%v)", got, err)
	}
	want := filepath.Join(root, "a", WorkspaceFile)
	if err := os.WriteFile(want, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := FindWorkspace(deep); err != nil || got != want {
		t.Errorf("FindWorkspace = %q, %v; want %q", got, err, want)
	}
	if err := os.Mkdir(filepath.Join(deep, WorkspaceFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, _ := FindWorkspace(deep); got != want {
		t.Errorf("a directory named %s must be ignored, got %q", WorkspaceFile, got)
	}
	ws, err := LoadWorkspace(want)
	if err != nil || ws.Path != want {
		t.Errorf("LoadWorkspace: %v, %q", err, ws.Path)
	}
}
