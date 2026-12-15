package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
	"github.com/causewalk/causewalk/internal/tui"
)

func TestTUINeedsATerminal(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var out, errOut bytes.Buffer
	code := runWith([]string{"tui"}, &out, &errOut, testDeps(d.Host()))
	if code != ExitUsage {
		t.Fatalf("exit %d, want %d", code, ExitUsage)
	}
	if !strings.Contains(errOut.String(), "interactive terminal") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

// fakeTUI records the options the TUI was started with and runs one load,
// as the real TUI does at start.
type fakeTUI struct {
	calls  int
	opt    tui.Options
	report model.Report
	err    error
}

func (f *fakeTUI) run(ctx context.Context, opt tui.Options) error {
	f.calls++
	f.opt = opt
	f.report, f.err = opt.Load(ctx)
	return nil
}

func TestTUIRunsDiagnosis(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		args      []string
		env       map[string]string
		wantColor bool
	}{
		{name: "tui command", args: []string{"tui", "--since", "2h"}, wantColor: true},
		{name: "no arguments in a terminal", args: nil, wantColor: true},
		{name: "NO_COLOR", args: []string{"tui"}, env: map[string]string{"NO_COLOR": "1"}},
		{name: "--color never", args: []string{"tui", "--color", "never"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := aofStack(t)
			var fake fakeTUI
			deps := testDeps(d.Host())
			deps.interactive = func() bool { return true }
			deps.runTUI = fake.run
			deps.getenv = func(k string) string { return tt.env[k] }
			var out, errOut bytes.Buffer
			if code := runWith(tt.args, &out, &errOut, deps); code != ExitOK {
				t.Fatalf("exit %d, stderr %q", code, errOut.String())
			}
			if fake.calls != 1 || fake.err != nil {
				t.Fatalf("calls %d, load error %v", fake.calls, fake.err)
			}
			if out.Len() != 0 {
				t.Errorf("nothing may be printed outside the TUI: %q", out.String())
			}
			if fake.opt.Style.Color != tt.wantColor {
				t.Errorf("colour = %v, want %v", fake.opt.Style.Color, tt.wantColor)
			}
			if fake.opt.RulesChecked == 0 {
				t.Error("rules checked not passed")
			}
			var found bool
			for _, f := range fake.report.Findings {
				if f.RuleID == "redis.aof-corruption" {
					found = true
				}
			}
			if !found {
				t.Errorf("the TUI must load a diagnosis, got %d findings", len(fake.report.Findings))
			}
			if tt.name == "tui command" && fake.opt.Window.String() != "2h0m0s" {
				t.Errorf("window = %s, want --since", fake.opt.Window)
			}
		})
	}
}

// The TUI's live logs go through the engine and the Docker provider to the
// daemon, redacted on the way.
func TestTUIFollowsLogs(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var fake fakeTUI
	deps := testDeps(d.Host())
	deps.interactive = func() bool { return true }
	deps.runTUI = fake.run
	var out, errOut bytes.Buffer
	if code := runWith([]string{"tui"}, &out, &errOut, deps); code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if fake.opt.Follow == nil {
		t.Fatal("the TUI was started without a log follower")
	}
	if fake.opt.Style.Location != time.Local {
		t.Error("the TUI must show log times in the local zone, like its header clock")
	}
	// The backend runs; redis restarts in a loop and cannot be followed.
	var backend, redis model.Service
	for _, s := range fake.report.Services {
		switch s.Name {
		case "kfks-backend-1":
			backend = s
		case "kfks-redis-1":
			redis = s
		}
	}
	if backend.Name == "" || redis.Name == "" {
		t.Fatalf("backend or redis missing from %d services", len(fake.report.Services))
	}
	err := fake.opt.Follow(context.Background(), redis, func(model.LogLine) {})
	if err == nil || err.Error() != "kfks-redis-1 is not running (restarting, exit code 1)" {
		t.Errorf("following a restarting container: %v", err)
	}
	d.Emit(backend.Name, dockertest.LogEntry{At: time.Now(), Stream: "stdout", Text: "connecting to redis://:Hunter2secret@cache:6379"})
	d.EndFollow(backend.Name)
	var got []string
	if err := fake.opt.Follow(context.Background(), backend, func(l model.LogLine) { got = append(got, l.Text) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || strings.Contains(got[0], "Hunter2secret") || !strings.Contains(got[0], "redis://") {
		t.Errorf("followed %q, want one redacted line", got)
	}

	other := backend
	other.Target = "elsewhere"
	if err := fake.opt.Follow(context.Background(), other, func(model.LogLine) {}); err == nil {
		t.Error("a service of a target outside the scan must be refused")
	}
}
