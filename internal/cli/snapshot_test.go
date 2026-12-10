package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker/dockertest"
)

// deployStack is a small stack before (v=1) or after (v=2) a deploy that
// halves the backend's heap and memory limit, changes the Redis timeout and
// the image, and adds a worker.
func deployStack(t *testing.T, v int) *dockertest.Daemon {
	t.Helper()
	d := dockertest.New(t)
	backend := dockertest.Fixture{ID: "b1", Name: "shop-backend-1", Image: "acme/backend:1.4.0", ImageID: "sha256:1111111111111111",
		Status: "running", Health: "healthy", Labels: compose("shop", "backend", "1"),
		Env:    []string{"JAVA_OPTS=-Xmx2g", "REDIS_TIMEOUT=5000", "DB_PASSWORD=Hunter2Secret", "DATABASE_URL=postgres://app:Hunter2Secret@db:5432/shop"},
		Memory: 4 << 30, Mounts: []map[string]any{{"Type": "bind", "Source": "/srv/shop", "Destination": "/app", "RW": true}},
		Healthcheck: map[string]any{"Test": []string{"CMD-SHELL", "curl -f localhost:8080/health"}, "Interval": int64(30e9)}}
	if v == 2 {
		backend.Image, backend.ImageID = "acme/backend:1.5.0", "sha256:2222222222222222"
		backend.Env = []string{"JAVA_OPTS=-Xmx1g", "REDIS_TIMEOUT=1000", "DB_PASSWORD=OtherSecret99", "DATABASE_URL=postgres://app:OtherSecret99@db:5432/shop"}
		backend.Memory = 2 << 30
		backend.Health, backend.Restarts = "unhealthy", 3
	}
	d.Add(backend)
	d.Add(dockertest.Fixture{ID: "r1", Name: "shop-redis-1", Image: "redis:7.2", ImageID: "sha256:3333333333333333", Status: "running",
		Labels: compose("shop", "redis", "1")})
	if v == 2 {
		d.Add(dockertest.Fixture{ID: "w1", Name: "shop-worker-1", Image: "acme/worker:1.0.0", Status: "running", Labels: compose("shop", "worker", "1")})
	}
	return d
}

func snapshotDeps(t *testing.T, host, dir string) deps {
	t.Helper()
	d := testDeps(host)
	d.snapshotDir = func() (string, error) { return dir, nil }
	return d
}

func TestSnapshotAndDiff(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "snapshots")
	before := snapshotDeps(t, deployStack(t, 1).Host(), dir)
	after := snapshotDeps(t, deployStack(t, 2).Host(), dir)
	run := func(d deps, args ...string) (string, string, int) {
		var out, errOut bytes.Buffer
		code := runWith(args, &out, &errOut, d)
		return out.String(), errOut.String(), code
	}

	out, errOut, code := run(before, "snapshot", "create", "--name", "before-deploy")
	if code != ExitOK {
		t.Fatalf("create: exit %d %s", code, errOut)
	}
	if !strings.Contains(out, "Saved snapshot default/before-deploy: 1 target, 2 services") || !strings.Contains(out, "stackdoctor diff before-deploy") {
		t.Errorf("create output:\n%s", out)
	}
	if _, errOut, code := run(before, "snapshot", "create", "--name", "before-deploy"); code != ExitUsage || !strings.Contains(errOut, "--force") {
		t.Errorf("duplicate name: exit %d %s", code, errOut)
	}
	if _, _, code := run(after, "snapshot", "create", "--name", "after-deploy"); code != ExitOK {
		t.Fatal("create after")
	}

	// Snapshots hold no secret, in any form.
	files, _ := filepath.Glob(filepath.Join(dir, "default", "*.json.gz"))
	if len(files) != 2 {
		t.Fatalf("files %v", files)
	}
	for _, f := range files {
		fh, _ := os.Open(f)
		zr, err := gzip.NewReader(fh)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(zr)
		fh.Close()
		for _, secret := range []string{"Hunter2Secret", "OtherSecret99"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s contains %s", f, secret)
			}
		}
		if bytes.Contains(raw, []byte(`"container.logs"`)) {
			t.Errorf("%s keeps logs", f)
		}
		if !bytes.Contains(raw, []byte(`"targets":[{"name":"local","connection":{"type":"local"}`)) {
			t.Errorf("%s does not record how its targets were reached", f)
		}
	}

	out, _, _ = run(before, "snapshot", "list", "--color", "never")
	for _, want := range []string{"WORKSPACE  NAME", "default    before-deploy", "default    after-deploy", "Directory: " + dir} {
		if !strings.Contains(out, want) {
			t.Errorf("list missing %q:\n%s", want, out)
		}
	}
	out, _, code = run(before, "snapshot", "show", "after-deploy", "--color", "never")
	if code != ExitOK || !strings.Contains(out, "Snapshot default/after-deploy") || !strings.Contains(out, "acme/worker:1.0.0") {
		t.Errorf("show: exit %d\n%s", code, out)
	}

	out, errOut, code = run(before, "diff", "before-deploy", "after-deploy", "--color", "never")
	if code != ExitOK {
		t.Fatalf("diff: exit %d %s", code, errOut)
	}
	for _, want := range []string{
		"~ shop-backend-1",
		"image              acme/backend:1.4.0 → acme/backend:1.5.0",
		"env.REDIS_TIMEOUT  5000 → 1000",
		"memory_limit       4 GiB → 2 GiB  (halved)",
		"jvm.max_heap       2 GiB → 1 GiB  (halved)",
		"health             healthy → unhealthy",
		"restart_count      0 → 3  (+3 restarts)",
		"+ shop-worker-1  acme/worker:1.0.0",
		"1 service changed, 1 added",
		"Note: secret environment values are masked",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("diff missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "DATABASE_URL") {
		t.Errorf("a URL whose only change is its masked password must not show as changed:\n%s", out)
	}

	// Live diff: scans now (the "after" daemon) against a snapshot.
	out, _, code = run(after, "diff", "before-deploy", "-o", "json", "--exit-code")
	if code != ExitFindings {
		t.Errorf("--exit-code with changes: exit %d", code)
	}
	var d model.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if d.From.Name != "before-deploy" || d.To.Name != "now" || len(d.Services) != 2 {
		t.Errorf("live diff %+v", d)
	}
	if _, _, code := run(after, "diff", "after-deploy", "--exit-code"); code != ExitOK {
		t.Errorf("no changes since after-deploy: exit %d", code)
	}

	out, _, _ = run(before, "diff", "before-deploy", "after-deploy", "-o", "markdown")
	for _, want := range []string{"## Changes from before-deploy", "### shop-backend-1 (local)", "| jvm.max_heap | `2 GiB` | `1 GiB` | halved |", "- added: local/shop-worker-1"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}

	// The live scan cannot reach the target: nothing is reported as removed.
	down := snapshotDeps(t, "unix:///nonexistent/docker.sock", dir)
	out, _, code = run(down, "diff", "before-deploy", "--color", "never")
	if code != ExitConnection || !strings.Contains(out, "✗ target local not compared: could not be scanned in now") ||
		!strings.Contains(out, "Nothing compared.") || strings.Contains(out, "- shop-") {
		t.Errorf("unreachable live diff: exit %d\n%s", code, out)
	}

	if _, errOut, code := run(before, "diff", "nope"); code != ExitUsage || !strings.Contains(errOut, "no snapshot nope") {
		t.Errorf("unknown snapshot: exit %d %s", code, errOut)
	}
	if _, errOut, code := run(before, "diff", "before-deploy", "after-deploy", "-t", "x"); code != ExitUsage || !strings.Contains(errOut, "use them with one snapshot") {
		t.Errorf("-t with two snapshots: exit %d %s", code, errOut)
	}
	if out, _, code := run(before, "snapshot", "delete", "before-deploy"); code != ExitOK || !strings.Contains(out, "Deleted snapshot default/before-deploy") {
		t.Errorf("delete: exit %d %s", code, out)
	}
	if out, _, _ := run(before, "snapshot", "list"); strings.Contains(out, "before-deploy") {
		t.Errorf("still listed after delete:\n%s", out)
	}
}

func TestSnapshotNotSavedWhenNothingReachable(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "snapshots")
	d := snapshotDeps(t, "unix:///nonexistent/docker.sock", dir)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"snapshot", "create", "--name", "x"}, &out, &errOut, d); code != ExitConnection {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "default", "x.json.gz")); err == nil {
		t.Error("an empty snapshot was saved")
	}
}
