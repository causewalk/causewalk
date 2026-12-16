package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
)

var testNow = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

func sid(t *testing.T, kind model.ServiceKind, name string) model.ServiceID {
	t.Helper()
	id, err := model.NewServiceID("prod", kind, name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func obs(t *testing.T, kind string, svc model.ServiceID, payload any) model.Observation {
	t.Helper()
	o, err := model.NewObservation("prod", "docker", kind, svc, testNow, payload)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// fixture is a small workspace: a Linux host, a failing redis and a backend
// that depends on it, plus an nginx without findings.
func fixture(t *testing.T) model.Report {
	t.Helper()
	host := sid(t, model.KindHost, "prod")
	redis := sid(t, model.KindContainer, "shop-redis-1")
	backend := sid(t, model.KindContainer, "shop-backend-1")
	nginx := sid(t, model.KindContainer, "edge")
	started := testNow.Add(-3 * time.Hour)

	r := model.NewReport("test", testNow)
	r.Targets = []string{"prod"}
	r.Services = []model.Service{
		{ID: backend, Target: "prod", Name: "shop-backend-1", Kind: model.KindContainer, Type: "spring-boot", TypeSource: model.TypeFromImage, Project: "shop", ComposeService: "backend", Image: "shop/backend:1.4"},
		{ID: nginx, Target: "prod", Name: "edge", Kind: model.KindContainer, Type: "nginx", TypeSource: model.TypeFromImage, Image: "nginx:1.27"},
		{ID: host, Target: "prod", Name: "prod", Kind: model.KindHost, Type: "linux"},
		{ID: redis, Target: "prod", Name: "shop-redis-1", Kind: model.KindContainer, Type: "redis", TypeSource: model.TypeFromImage, Project: "shop", ComposeService: "redis", Image: "redis:7"},
	}
	r.Observations = []model.Observation{
		obs(t, model.ObsContainerState, redis, model.ContainerState{Status: "restarting", Restarting: true, RestartCount: 12, RestartPolicy: "always"}),
		obs(t, model.ObsContainerState, backend, model.ContainerState{Status: "running", Running: true, StartedAt: &started, Health: "unhealthy", FailingStreak: 4, LastProbeOutput: "connection refused"}),
		obs(t, model.ObsContainerState, nginx, model.ContainerState{Status: "running", Running: true, StartedAt: &started, Ports: []model.PortMapping{{ContainerPort: 80, Protocol: "tcp", HostPort: 8080}}}),
		obs(t, model.ObsContainerLogs, redis, model.ContainerLogs{Lines: []model.LogLine{
			{At: testNow.Add(-2 * time.Minute), Stream: "stdout", Text: "Bad file format reading the append only file"},
			{At: testNow.Add(-time.Minute), Stream: "stderr", Text: "requirepass ****"},
		}}),
	}
	r.Edges = []model.Edge{{From: backend, To: redis, Source: model.EdgeFromComposeDependsOn, Confidence: model.ConfidenceHigh}}
	cause := model.Finding{
		ID: "f_cause", RuleID: "redis.aof-corruption", Title: "Redis AOF file is corrupted", Severity: model.SeverityCritical,
		Confidence: model.ConfidenceHigh, Role: model.RoleCause, Services: []model.ServiceID{redis}, RootCause: true, Impacts: []string{"f_sym"},
		Evidence:       []model.Evidence{{Source: "logs", At: testNow.Add(-2 * time.Minute), Text: "Bad file format reading the append only file"}},
		Recommendation: []model.Step{{Text: "Back up the AOF directory first.", Command: "docker cp shop-redis-1:/data ./redis-backup"}},
	}
	symptom := model.Finding{
		ID: "f_sym", RuleID: "docker.health-failing", Title: "Container health check failing", Severity: model.SeverityError,
		Confidence: model.ConfidenceMedium, Role: model.RoleSymptom, Services: []model.ServiceID{backend}, CausedBy: []string{"f_cause"},
		LinkReasons: []string{"backend depends on redis (compose_depends_on, high)"},
		Evidence:    []model.Evidence{{Source: "state", Text: "container health unhealthy"}},
	}
	r.Findings = []model.Finding{cause, symptom}
	return r
}

func key(s string) tea.KeyPressMsg {
	switch s {
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	r := []rune(s)[0]
	return tea.KeyPressMsg{Code: r, Text: s}
}

// harness drives a Model synchronously, running load commands inline.
type harness struct {
	t     *testing.T
	m     Model
	loads int
}

func newHarness(t *testing.T, r model.Report, loadErr error) *harness {
	t.Helper()
	h := &harness{t: t}
	opt := Options{
		Load: func(context.Context) (model.Report, error) {
			h.loads++
			return r, loadErr
		},
		RulesChecked: 23,
		Now:          func() time.Time { return testNow },
		Window:       30 * time.Minute,
	}
	h.m = New(context.Background(), opt)
	h.send(tea.WindowSizeMsg{Width: 120, Height: 30})
	h.run(h.m.Init())
	return h
}

// run executes a command and feeds load results back; ticks are dropped.
func (h *harness) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range msg {
			if c == nil {
				continue
			}
			if lm, ok := runIfLoad(c); ok {
				h.send(lm)
			}
		}
	case loadedMsg:
		h.send(msg)
	}
}

// runIfLoad runs c unless it is the spinner tick (which would sleep).
func runIfLoad(c tea.Cmd) (tea.Msg, bool) {
	done := make(chan tea.Msg, 1)
	go func() { done <- c() }()
	select {
	case msg := <-done:
		_, isLoad := msg.(loadedMsg)
		return msg, isLoad
	case <-time.After(50 * time.Millisecond):
		return nil, false // the 100ms spinner tick
	}
}

func (h *harness) send(msg tea.Msg) tea.Cmd {
	next, cmd := h.m.Update(msg)
	h.m = next.(Model)
	return cmd
}

func (h *harness) press(keys ...string) {
	for _, k := range keys {
		h.run(h.send(key(k)))
	}
}

func (h *harness) screen() string {
	h.t.Helper()
	v := h.m.View()
	if !v.AltScreen {
		h.t.Error("view should use the alternate screen")
	}
	return ansi.Strip(v.Content)
}

func wantContains(t *testing.T, screen string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(screen, w) {
			t.Errorf("screen missing %q:\n%s", w, screen)
		}
	}
}

func TestServicesScreen(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	s := h.screen()
	wantContains(t, s,
		"Causewalk", "4 services", "1 critical · 1 error", "window 30m0s",
		"prod", "Linux host", "shop", "backend", "redis", "standalone", "edge",
		"‼ redis", "✗ backend",
		"↑↓ move · Enter details",
	)
	h.press("m")
	wantContains(t, h.screen(), "· dependencies", "shop-backend-1 (spring-boot)", "└── ‼ shop-redis-1 (redis) ← likely root cause", "compose_depends_on")
	h.press("S")
	// First selectable row is the host; the preview follows the cursor.
	if got := h.m.selected(); got != sid(t, model.KindHost, "prod") {
		t.Fatalf("selected %q, want the host", got)
	}
	h.press("down", "down")
	wantContains(t, h.screen(), "shop-redis-1 (redis) · compose shop", "restarting", "Redis AOF file is corrupted", "Logs (last 2 of 2)")
	if len(strings.Split(h.m.View().Content, "\n")) != 30 {
		t.Errorf("view should fill the terminal height exactly")
	}
}

func TestNavigationSkipsHeadingsAndClamps(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("up", "up")
	if got := h.m.selected(); got != sid(t, model.KindHost, "prod") {
		t.Fatalf("up at the top moved to %q", got)
	}
	h.press("down", "down", "down", "down", "down", "down")
	if got := h.m.selected(); got != sid(t, model.KindContainer, "edge") {
		t.Fatalf("down at the bottom = %q, want edge", got)
	}
	h.press("g")
	if got := h.m.selected(); got != sid(t, model.KindHost, "prod") {
		t.Fatalf("g = %q, want the first service", got)
	}
}

func TestDetailLogsAndBack(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("down") // backend
	h.press("enter")
	wantContains(t, h.screen(), "· service", "shop-backend-1 (spring-boot)", "health unhealthy (4 failed checks in a row)",
		"Depends on: shop-redis-1 (compose_depends_on, high)", "Container health check failing", "why: backend depends on redis")

	h.press("down") // redis
	h.press("esc", "down", "enter")
	wantContains(t, h.screen(), "Used by:    shop-backend-1", "Suggested steps", "$ docker cp shop-redis-1:/data ./redis-backup")

	h.press("l")
	s := h.screen()
	wantContains(t, s, "· logs", "Logs · redis", "Dec 09 09:58:00 Bad file format", "requirepass ****")
	h.press("esc")
	wantContains(t, h.screen(), "· service")
	h.press("esc")
	wantContains(t, h.screen(), "↑↓ move · Enter details")
}

func TestDiagnosisScreen(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("D")
	wantContains(t, h.screen(), "· diagnosis", "Likely root cause", "CRITICAL · Redis AOF file is corrupted",
		"Impact:    shop-redis-1 → shop-backend-1", "Explained by other findings")
	h.press("S")
	wantContains(t, h.screen(), "Linux host")
}

func TestPageScrolling(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.send(tea.WindowSizeMsg{Width: 60, Height: 8})
	h.press("D")
	if !strings.Contains(h.screen(), "more below") {
		t.Fatalf("a long page should say there is more:\n%s", h.screen())
	}
	h.press("G")
	if strings.Contains(h.screen(), "more below") {
		t.Errorf("at the end there is nothing below:\n%s", h.screen())
	}
	if h.m.pageAt != len(h.m.page)-h.m.bodyHeight() {
		t.Errorf("pageAt = %d, want %d", h.m.pageAt, len(h.m.page)-h.m.bodyHeight())
	}
	for _, l := range strings.Split(h.m.View().Content, "\n") {
		if w := ansi.StringWidth(l); w > 60 {
			t.Errorf("line wider than the terminal (%d): %q", w, l)
		}
	}
}

func TestHelpAndQuit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("?")
	wantContains(t, h.screen(), "Keys", "diagnosis: root-cause candidates", "read-only")
	h.press("x") // any key closes help
	wantContains(t, h.screen(), "Linux host")

	for _, k := range []string{"q", "ctrl+c"} {
		cmd := h.send(key(k))
		if cmd == nil {
			t.Fatalf("%s: no command", k)
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Errorf("%s should quit", k)
		}
	}
}

func TestRescanKeepsSelection(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("down", "down")
	before := h.m.selected()
	h.press("r")
	if h.loads != 2 {
		t.Fatalf("loads = %d, want 2", h.loads)
	}
	if h.m.loading {
		t.Error("still loading after the result arrived")
	}
	if got := h.m.selected(); got != before {
		t.Errorf("selection after rescan = %q, want %q", got, before)
	}
}

func TestStaleLoadIgnored(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.send(loadedMsg{gen: 0, err: errors.New("old")})
	if h.m.err != nil {
		t.Error("a result from a superseded load must be ignored")
	}
}

func TestLoadingAndError(t *testing.T) {
	t.Parallel()
	m := New(context.Background(), Options{Load: func(context.Context) (model.Report, error) { return model.Report{}, nil }})
	if s := ansi.Strip(m.View().Content); !strings.Contains(s, "Scanning targets") {
		t.Errorf("initial screen should show loading:\n%s", s)
	}
	// Keys other than quit/help do nothing while loading.
	next, _ := m.Update(key("D"))
	if next.(Model).screen != screenServices {
		t.Error("D while loading should be ignored")
	}

	h := newHarness(t, model.Report{}, errors.New("docker: permission denied"))
	wantContains(t, h.screen(), "✗ docker: permission denied", "r: retry")
	h.press("r")
	if h.loads != 2 {
		t.Errorf("r should retry, loads = %d", h.loads)
	}
}

func TestColourOnlyWhenEnabled(t *testing.T) {
	t.Parallel()
	h := newHarness(t, fixture(t), nil)
	h.press("D")
	if strings.Contains(h.m.View().Content, "\x1b[31m") {
		t.Error("plain style must not emit report colours")
	}
	h2 := newHarness(t, fixture(t), nil)
	h2.m.opt.Style = report.Style{Color: true}
	h2.press("r", "D")
	if !strings.Contains(h2.m.View().Content, "\x1b[") {
		t.Error("colour style should colour the report")
	}
}

func TestNoServicesShowsWhy(t *testing.T) {
	t.Parallel()
	r := model.NewReport("test", testNow)
	r.Targets = []string{"prod"}
	r.Errors = []model.TargetError{{Target: "prod", Stage: "connect", Message: "ssh: handshake failed"}}
	h := newHarness(t, r, nil)
	h.press("down", "enter", "l") // nothing to select: must not open empty screens
	wantContains(t, h.screen(), "prod  ✗ connect failed", "ssh: handshake failed", "↑↓ move")
}

// v0.2 exit criterion: the TUI navigates a multi-target environment, one
// heading per target, with the cursor reaching every target's services.
func TestNavigateWorkspaceEnvironment(t *testing.T) {
	t.Parallel()
	r := model.NewReport("test", testNow)
	r.Workspace, r.Environment = "shop", "test"
	r.Targets = []string{"app", "api", "db"}
	for _, tg := range r.Targets {
		for _, n := range []string{"shop-backend-1", "shop-redis-1"} {
			id, err := model.NewServiceID(tg, model.KindContainer, n)
			if err != nil {
				t.Fatal(err)
			}
			r.Services = append(r.Services, model.Service{ID: id, Target: tg, Name: n, Kind: model.KindContainer,
				Type: "redis", TypeSource: model.TypeFromImage, Project: "shop"})
		}
	}
	r.Errors = []model.TargetError{{Target: "db", Stage: "connect", Message: "dial tcp 192.0.2.9:22: i/o timeout"}}
	r.Services = r.Services[:4] // db could not be scanned
	h := newHarness(t, r, nil)
	wantContains(t, h.screen(), "env test", "1/3 targets failed", "4 services", "app", "api", "db  ✗ connect failed")

	var visited []string
	for range 6 {
		visited = append(visited, string(h.m.selected()))
		h.press("down")
	}
	visited = slices.Compact(visited)
	want := []string{"app/container/shop-backend-1", "app/container/shop-redis-1", "api/container/shop-backend-1", "api/container/shop-redis-1"}
	if !slices.Equal(visited, want) {
		t.Errorf("cursor visited %v, want %v", visited, want)
	}
	h.press("enter")
	wantContains(t, h.screen(), "Causewalk · service", "shop-redis-1", "target api")
}

func TestLogsExplainWhyEmpty(t *testing.T) {
	t.Parallel()
	r := fixture(t)
	backend := sid(t, model.KindContainer, "shop-backend-1")
	r.Gaps = []model.CapabilityGap{{Target: "prod", Provider: "docker", Check: "logs shop-backend-1", Service: backend,
		Reason: "configured logging driver does not support reading"}}
	h := newHarness(t, r, nil)
	h.press("down", "l") // backend
	wantContains(t, h.screen(), "Logs · backend", "Nothing collected. The logs could not be read: configured logging driver does not support reading")
}
