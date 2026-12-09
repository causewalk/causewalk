package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker/dockertest"
)

// aofStack is the PRD incident as a fake daemon: Redis AOF corruption in a restart
// loop, a backend that cannot connect and an nginx that depends on the backend.
func aofStack(t *testing.T) *dockertest.Daemon {
	t.Helper()
	d := dockertest.New(t)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	d.Add(dockertest.Fixture{ID: "r1", Name: "kfks-redis-1", Image: "redis:7.2", Status: "restarting", Restarts: 14, ExitCode: 1,
		Labels: compose("kfks", "redis", "1")})
	d.AddLogs("r1", false,
		dockertest.LogEntry{At: now.Add(-6 * time.Minute), Stream: "stdout", Text: "1:M 09 Dec 2026 09:54:00.130 # Bad file format reading the append only file appendonly.aof.1.incr.aof: make a backup of your AOF file, then use ./redis-check-aof --fix <filename.manifest>"},
	)
	backend := compose("kfks", "backend", "1")
	backend["stackdoctor.type"] = "spring-boot"
	backend["com.docker.compose.depends_on"] = "redis:service_started:false,postgres:service_healthy:false"
	d.Add(dockertest.Fixture{ID: "b1", Name: "kfks-backend-1", Image: "acme/backend:1.5.0", Status: "running", Health: "unhealthy", Labels: backend})
	d.AddLogs("b1", false,
		dockertest.LogEntry{At: now.Add(-5 * time.Minute), Stream: "stderr", Text: "Caused by: io.netty.channel.AbstractChannel$AnnotatedConnectException: Connection refused: redis/172.18.0.3:6379 password=Pa55w0rd"},
	)
	d.Add(dockertest.Fixture{ID: "p1", Name: "kfks-postgres-1", Image: "postgres:18", Status: "running", Health: "healthy", Labels: compose("kfks", "postgres", "1")})
	nginx := compose("kfks", "nginx", "1")
	nginx["com.docker.compose.depends_on"] = "backend:service_started:false"
	d.Add(dockertest.Fixture{ID: "n1", Name: "kfks-nginx-1", Image: "nginx:1.27", Status: "running", Labels: nginx})
	d.AddLogs("n1", false,
		dockertest.LogEntry{At: now.Add(-4 * time.Minute), Stream: "stderr", Text: `2026/12/09 09:56:00 [error] 29#29: *812 connect() failed (111: Connection refused) while connecting to upstream, client: 172.18.0.1, server: _, request: "GET /api/orders HTTP/1.1", upstream: "http://172.18.0.6:8080/api/orders"`},
	)
	return d
}

func TestDiagnoseText(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var out, errOut bytes.Buffer
	code := runWith([]string{"diagnose"}, &out, &errOut, testDeps(d.Host()))
	if code != ExitFindings {
		t.Fatalf("exit %d (want 1: critical finding), stderr %q\n%s", code, errOut.String(), out.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("findings exit must not print an error: %q", errOut.String())
	}
	got := out.String()
	for _, want := range []string{
		"Likely root cause\n",
		"CRITICAL · Redis AOF corruption   (confidence high)",
		"Service:   kfks-redis-1 (redis) · compose kfks · target local",
		"Impact:    kfks-redis-1 → kfks-backend-1 → kfks-nginx-1",
		"[logs 6m ago] 1:M 09 Dec 2026 09:54:00.130 # Bad file format",
		"Suggested steps (run manually, in order):",
		"$ redis-check-aof appendonlydir/appendonly.aof.manifest",
		"Explained by other findings",
		"kfks-backend-1 · Connections to a dependency refused ← Redis AOF corruption on kfks-redis-1",
		"why: kfks-backend-1 depends on kfks-redis-1 (compose_depends_on, high confidence: backend depends_on redis (service_started)), and kfks-redis-1 showed problems 1m earlier",
		"kfks-redis-1 · Container restart loop ← Redis AOF corruption on kfks-redis-1",
		"1 root-cause candidate, 4 related findings, 0 unexplained findings across 4 services.",
		"Findings are candidates",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q\n---\n%s", want, got)
		}
	}
	if strings.Contains(got, "Pa55w0rd") {
		t.Error("secret leaked into diagnose output")
	}
}

func TestDiagnoseJSONAndFailOn(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"diagnose", "-o", "json"}, &out, &errOut, testDeps(d.Host())); code != ExitFindings {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Edges) != 3 { // backend→redis, backend→postgres, nginx→backend
		t.Errorf("edges = %+v", r.Edges)
	}
	var roots []string
	for _, f := range r.Findings {
		if f.RootCause {
			roots = append(roots, f.RuleID)
		}
	}
	if strings.Join(roots, ",") != "redis.aof-corruption" {
		t.Errorf("root causes = %v", roots)
	}
	if strings.Contains(out.String(), "Pa55w0rd") {
		t.Error("secret leaked into JSON")
	}

	// A healthy stack exits 0; --fail-on error makes the unhealthy-only stack fail.
	h := dockertest.New(t)
	h.Add(dockertest.Fixture{ID: "a1", Name: "web", Image: "nginx:1.27", Status: "running", Health: "unhealthy"})
	out.Reset()
	if code := runWith([]string{"diagnose"}, &out, &errOut, testDeps(h.Host())); code != ExitOK {
		t.Errorf("error finding below default --fail-on critical: exit %d", code)
	}
	if code := runWith([]string{"diagnose", "--fail-on", "error"}, &out, &errOut, testDeps(h.Host())); code != ExitFindings {
		t.Errorf("--fail-on error: exit %d", code)
	}
	if code := runWith([]string{"diagnose", "--fail-on", "fatal"}, &out, &errOut, testDeps(h.Host())); code != ExitUsage {
		t.Errorf("bad --fail-on: exit %d", code)
	}
}

func TestDiagnoseHealthy(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "a1", Name: "web", Image: "nginx:1.27", Status: "running", Health: "healthy"})
	var out, errOut bytes.Buffer
	if code := runWith([]string{"diagnose"}, &out, &errOut, testDeps(d.Host())); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "✓ No problems found in 1 service (16 rules checked).") {
		t.Errorf("output:\n%s", out.String())
	}
}
