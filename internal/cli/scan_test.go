package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

func testDeps(host string) deps {
	now := func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }
	return deps{
		now:    now,
		getenv: func(string) string { return "" },
		dockerE: func() (connection.DockerEnv, error) {
			return connection.DockerEnv{
				Getenv: func(k string) string {
					if k == "DOCKER_HOST" {
						return host
					}
					return ""
				},
				Home: "/home/u", FS: fstest.MapFS{},
			}, nil
		},
		engine: func(p []discovery.Provider, opts ...engine.Option) (*engine.Engine, error) {
			diag, err := builtinDiagnostics()
			if err != nil {
				return nil, err
			}
			return engine.New("test", p, append([]engine.Option{engine.WithClock(now), engine.WithDiagnostics(diag)}, opts...)...), nil
		},
		sshEnv: func() (connection.SSHEnv, error) {
			return connection.SSHEnv{}, errors.New("no SSH in this test")
		},
		configPath: func() (string, error) { return "/nonexistent/causewalk/config.yaml", nil },
	}
}

func compose(project, service, number string) map[string]string {
	return map[string]string{
		"com.docker.compose.project":          project,
		"com.docker.compose.service":          service,
		"com.docker.compose.container-number": number,
	}
}

func fakeStack(t *testing.T) *dockertest.Daemon {
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "a1", Name: "kfks-postgres-1", Image: "postgres:18", Status: "running", Health: "healthy",
		Labels: compose("kfks", "postgres", "1"),
		Ports: map[string][]map[string]string{
			"5432/tcp": {{"HostIp": "0.0.0.0", "HostPort": "5432"}},
			"9187/tcp": nil, // exposed, not published
		}})
	d.Add(dockertest.Fixture{ID: "b2", Name: "kfks-redis-1", Image: "redis:8-alpine", Status: "restarting", Restarts: 7, ExitCode: 1,
		Labels: compose("kfks", "redis", "1")})
	backend := compose("kfks", "backend", "2")
	backend["causewalk.type"] = "spring-boot"
	d.Add(dockertest.Fixture{ID: "c3", Name: "kfks-backend-2", Image: "my-company/backend:1.5.0", Status: "running", Health: "unhealthy",
		Labels: backend})
	// Exited with a stale health status, like Harbor's trivy-adapter on a real server.
	d.Add(dockertest.Fixture{ID: "d4", Name: "scratchpad", Image: "acme/custom-postgres:1", Status: "exited", ExitCode: 0, Health: "starting"})
	return d
}

func TestScanText(t *testing.T) {
	t.Parallel()
	d := fakeStack(t)
	var out, errOut bytes.Buffer
	code := runWith([]string{"scan"}, &out, &errOut, testDeps(d.Host()))
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	got := out.String()
	for _, want := range []string{
		"✓ Docker environment detected",
		"Connected via: " + d.Host(),
		"Docker 27.4.0 · Docker Engine - Community (API 1.47, linux/arm64)",
		"Discovered 4 containers: 1 running, 1 unhealthy, 1 restarting, 1 exited",
		"Compose project: kfks (3 containers)",
		"SERVICE", "TYPE",
		"postgres", "running (1h)", "healthy", "5432→5432/tcp",
		"redis", "restarting", "7",
		"backend #2", "spring-boot", "unhealthy",
		"Standalone containers (1)",
		"scratchpad", "postgres?", "exited (0)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{" starting ", "9187"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("output should not show %q (stale health / unpublished port):\n%s", unwanted, got)
		}
	}
	if strings.Index(got, "Compose project: kfks") > strings.Index(got, "Standalone containers") {
		t.Errorf("standalone containers should be listed after compose projects:\n%s", got)
	}
}

func TestScanJSON(t *testing.T) {
	t.Parallel()
	d := fakeStack(t)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-o", "json"}, &out, &errOut, testDeps(d.Host())); code != ExitOK {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	for _, svc := range r.Services {
		if svc.Name == "kfks-backend-2" && (svc.Type != "spring-boot" || svc.TypeSource != model.TypeFromLabel || svc.ComposeService != "backend") {
			t.Errorf("backend service = %+v", svc)
		}
	}
	if r.SchemaVersion != model.SchemaVersion || len(r.Services) != 4 || len(r.Observations) != 1+4*4 || len(r.Errors) != 0 {
		t.Errorf("report: schema %d, %d services, %d observations, errors %v",
			r.SchemaVersion, len(r.Services), len(r.Observations), r.Errors)
	}
}

func TestScanJSONRedactsLogs(t *testing.T) {
	t.Parallel()
	d := fakeStack(t)
	d.AddLogs("c3", false, dockertest.LogEntry{
		At:     time.Date(2026, 12, 9, 9, 55, 0, 0, time.UTC),
		Stream: "stderr",
		Text:   "HikariPool-1 - Exception during pool initialization: jdbc:postgresql://app:Pa55w0rd@postgres:5432/kfks",
	})
	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-o", "json"}, &out, &errOut, testDeps(d.Host())); code != ExitOK {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	if strings.Contains(out.String(), "Pa55w0rd") {
		t.Fatal("password from container log leaked into JSON output")
	}
	if !strings.Contains(out.String(), "jdbc:postgresql://app:****@postgres:5432/kfks") {
		t.Errorf("redacted log line missing from output")
	}
}

func TestScanNoLogs(t *testing.T) {
	t.Parallel()
	d := fakeStack(t)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-o", "json", "--log-lines", "0"}, &out, &errOut, testDeps(d.Host())); code != ExitOK {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	if strings.Contains(out.String(), `"container.logs"`) {
		t.Error("--log-lines 0 should disable log collection")
	}
	for _, req := range d.Requests() {
		if strings.Contains(req, "/logs") {
			t.Errorf("logs requested despite --log-lines 0: %s", req)
		}
	}
}

func TestScanDaemonDown(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := runWith([]string{"scan"}, &out, &errOut, testDeps("unix:///nonexistent/causewalk.sock"))
	if code != ExitConnection {
		t.Fatalf("exit %d, want %d", code, ExitConnection)
	}
	if !strings.Contains(out.String(), "is Docker running?") {
		t.Errorf("output should explain the failure:\n%s", out.String())
	}
}

func TestScanBadOutput(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-o", "yaml"}, &out, &errOut, testDeps("unix:///x")); code != ExitUsage {
		t.Fatalf("exit %d, want %d", code, ExitUsage)
	}
}

// Markdown is a report format for diagnose and verify only; scan lists services.
func TestOutputFormats(t *testing.T) {
	t.Parallel()
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"scan", "-o", "markdown"}, "want text or json"},
		{[]string{"diagnose", "-o", "yaml"}, "want text, json or markdown"},
		{[]string{"verify", "-o", "html"}, "want text, json or markdown"},
	}
	for _, tt := range tests {
		var out, errOut bytes.Buffer
		if code := runWith(tt.args, &out, &errOut, testDeps("unix:///x")); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", tt.args, code, ExitUsage)
		}
		if !strings.Contains(errOut.String(), tt.want) {
			t.Errorf("%v: stderr %q, want %q", tt.args, errOut.String(), tt.want)
		}
	}
}
