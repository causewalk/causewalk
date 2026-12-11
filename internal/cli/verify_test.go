package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

// fakeTime is verify's clock: wait advances it instead of sleeping, and
// runs onWait (the deploy progressing between rounds).
type fakeTime struct {
	t      time.Time
	waits  []time.Duration
	onWait func(n int)
}

func (f *fakeTime) clock() time.Time { return f.t }
func (f *fakeTime) wait(_ context.Context, d time.Duration) error {
	f.waits = append(f.waits, d)
	f.t = f.t.Add(d)
	if f.onWait != nil {
		f.onWait(len(f.waits))
	}
	return nil
}

func verifyDeps(dk *dockertest.Daemon, ft *fakeTime) deps {
	d := testDeps(dk.Host())
	d.wait, d.clock = ft.wait, ft.clock
	return d
}

func TestVerifyWaitsForStart(t *testing.T) {
	t.Parallel()
	dk := dockertest.New(t)
	dk.Add(dockertest.Fixture{ID: "a1", Name: "api", Image: "my/api:2", Status: "running", Health: "starting"})
	dk.Add(dockertest.Fixture{ID: "b2", Name: "worker", Image: "my/worker:2", Status: "restarting", Restarts: 1})
	ft := &fakeTime{t: time.Unix(0, 0)}
	ft.onWait = func(n int) {
		switch n {
		case 1:
			dk.Replace(dockertest.Fixture{ID: "b2", Name: "worker", Image: "my/worker:2", Status: "running", Restarts: 1})
		case 2:
			dk.Replace(dockertest.Fixture{ID: "a1", Name: "api", Image: "my/api:2", Status: "running", Health: "healthy"})
		}
	}
	var out, errOut bytes.Buffer
	code := runWith([]string{"verify", "--timeout", "1m", "--interval", "10s"}, &out, &errOut, verifyDeps(dk, ft))
	if code != ExitOK {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, errOut.String(), out.String())
	}
	progress := errOut.String()
	for _, want := range []string{
		"round 1 (0s): 2 services not settled (api: health check starting, worker: restarting)",
		"round 2 (10s): 1 service not settled (api: health check starting)",
		"✓ verify passed after 20s (round 3)",
	} {
		if !strings.Contains(progress, want) {
			t.Errorf("stderr misses %q:\n%s", want, progress)
		}
	}
	if !strings.Contains(out.String(), "No problems found in 2 services") {
		t.Errorf("stdout:\n%s", out.String())
	}
}

func TestVerifyFailsAtTimeout(t *testing.T) {
	t.Parallel()
	dk := dockertest.New(t)
	dk.Add(dockertest.Fixture{ID: "a1", Name: "api", Image: "my/api:2", Status: "running", Health: "unhealthy"})
	ft := &fakeTime{t: time.Unix(0, 0)}
	var out, errOut bytes.Buffer
	code := runWith([]string{"verify", "--timeout", "25s", "--interval", "10s", "-o", "json"}, &out, &errOut, verifyDeps(dk, ft))
	if code != ExitFindings {
		t.Fatalf("exit %d\nstderr: %s", code, errOut.String())
	}
	// Rounds at 0s, 10s, 20s and 25s: the last pause is cut to the time left.
	if got := ft.waits; len(got) != 3 || got[2] != 5*time.Second {
		t.Errorf("waits %v", got)
	}
	if !strings.Contains(errOut.String(), "verify failed after 25s: 1 finding at or above error (Container health check failing on api)") {
		t.Errorf("stderr:\n%s", errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Findings) == 0 {
		t.Errorf("stdout is not the report: %v\n%s", err, out.String())
	}

	// The same state passes when only critical findings fail the gate.
	out.Reset()
	errOut.Reset()
	ft = &fakeTime{t: time.Unix(0, 0)}
	if code := runWith([]string{"verify", "--fail-on", "critical", "-q"}, &out, &errOut, verifyDeps(dk, ft)); code != ExitOK {
		t.Errorf("--fail-on critical: exit %d: %s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "round 1 (") {
		t.Errorf("-q printed progress: %s", errOut.String())
	}

	// Markdown for a CI job summary: the report only, progress stays on stderr.
	out.Reset()
	errOut.Reset()
	ft = &fakeTime{t: time.Unix(0, 0)}
	if code := runWith([]string{"verify", "--timeout", "25s", "-o", "markdown"}, &out, &errOut, verifyDeps(dk, ft)); code != ExitFindings {
		t.Errorf("-o markdown: exit %d, want %d", code, ExitFindings)
	}
	if !strings.HasPrefix(out.String(), "## Causewalk diagnosis\n") || strings.Contains(out.String(), "round ") {
		t.Errorf("-o markdown stdout:\n%s", out.String())
	}
}

func TestVerifyUsage(t *testing.T) {
	t.Parallel()
	dk := dockertest.New(t)
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"verify", "--timeout", "0s"}, "invalid --timeout"},
		{[]string{"verify", "--timeout", "2h"}, "invalid --timeout"},
		{[]string{"verify", "--timeout", "30s", "--interval", "1m"}, "invalid --interval"},
		{[]string{"verify", "--interval", "100ms"}, "invalid --interval"},
		{[]string{"verify", "--fail-on", "fatal"}, "invalid --fail-on"},
	} {
		var out, errOut bytes.Buffer
		code := runWith(tt.args, &out, &errOut, verifyDeps(dk, &fakeTime{}))
		if code != ExitUsage || !strings.Contains(errOut.String(), tt.want) {
			t.Errorf("%v: exit %d, stderr %q", tt.args, code, errOut.String())
		}
	}
}
