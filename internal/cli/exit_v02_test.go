package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

const threeTargets = `workspace: shop
settings:
  concurrency: 3
environments:
  test:
    targets:
      - {name: app, local: true}
      - {name: api, local: true}
      - {name: db, local: true}
`

// TestV02ExitCriteria checks the v0.2 exit criteria end to end (ROADMAP):
// a 3-target workspace scanned with --env test, the TUI loading that
// environment, and `diff before after` showing the PRD §9 story-3 changes
// (JVM heap halved, Redis timeout 5000 → 1000) on every target. Parallelism
// itself is covered by TestScanBoundedConcurrency, TUI navigation by
// tui.TestNavigateWorkspaceEnvironment.
func TestV02ExitCriteria(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "snapshots")
	before, _ := workspaceDeps(t, deployStack(t, 1).Host(), threeTargets)
	before.snapshotDir = func() (string, error) { return dir, nil }
	after := before
	after.dockerE = testDeps(deployStack(t, 2).Host()).dockerE
	run := func(d deps, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := runWith(args, &out, &errOut, d); code != ExitOK && code != ExitFindings {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out.String(), errOut.String())
		}
		return out.String()
	}

	out := run(before, "diagnose", "--env", "test", "--color", "never")
	for _, want := range []string{"Environment test · workspace shop · 3 targets", "3 targets: 3 scanned"} {
		if !strings.Contains(out, want) {
			t.Errorf("diagnose --env test lacks %q:\n%s", want, out)
		}
	}

	var fake fakeTUI
	tuiDeps := before
	tuiDeps.interactive = func() bool { return true }
	tuiDeps.runTUI = fake.run
	run(tuiDeps, "tui", "--env", "test")
	if fake.err != nil || fake.report.Environment != "test" || len(fake.report.Targets) != 3 || len(fake.report.Services) != 6 {
		t.Errorf("TUI load: err %v, env %q, %d targets, %d services", fake.err, fake.report.Environment, len(fake.report.Targets), len(fake.report.Services))
	}

	run(before, "snapshot", "create", "--env", "test", "--name", "before")
	run(after, "snapshot", "create", "--env", "test", "--name", "after")
	out = run(after, "diff", "before", "after", "--color", "never")
	for _, tg := range []string{"app", "api", "db"} {
		for _, want := range []string{"target " + tg + "\n~ shop-backend-1", "Container health check failing · shop-backend-1 (" + tg + ")"} {
			if !strings.Contains(out, want) {
				t.Errorf("diff lacks %q:\n%s", want, out)
			}
		}
	}
	for _, want := range []string{"jvm.max_heap       2 GiB → 1 GiB  (halved)", "env.REDIS_TIMEOUT  5000 → 1000"} {
		if n := strings.Count(out, want); n != 3 {
			t.Errorf("diff shows %q %d times, want once per target:\n%s", want, n, out)
		}
	}
}
