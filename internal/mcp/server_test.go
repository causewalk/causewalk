package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/causewalk/causewalk/internal/model"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

var (
	redisID   = model.MustServiceID("local", model.KindContainer, "shop-redis-1")
	backendID = model.MustServiceID("local", model.KindContainer, "shop-backend-1")
	otherID   = model.MustServiceID("prod", model.KindContainer, "shop-redis-1")
)

func obs(t *testing.T, target, kind string, svc model.ServiceID, payload any) model.Observation {
	t.Helper()
	o, err := model.NewObservation(target, "docker", kind, svc, t0, payload)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// fixture is a small diagnosed report: redis restarting with a corrupt AOF,
// backend refused by it.
func fixture(t *testing.T) model.Report {
	t.Helper()
	r := model.NewReport("test", t0)
	r.Targets = []string{"local"}
	r.Services = []model.Service{
		{ID: backendID, Target: "local", Name: "shop-backend-1", Kind: model.KindContainer, Type: "spring-boot", TypeSource: model.TypeFromImage, Project: "shop", ComposeService: "backend"},
		{ID: redisID, Target: "local", Name: "shop-redis-1", Kind: model.KindContainer, Type: "redis", TypeSource: model.TypeFromImage, Project: "shop", ComposeService: "redis", Image: "redis:7"},
	}
	var lines []model.LogLine
	for i := range 300 {
		lines = append(lines, model.LogLine{At: t0.Add(time.Duration(i) * time.Second), Stream: "stdout", Text: "ready to accept connections"})
	}
	lines = append(lines, model.LogLine{At: t0.Add(301 * time.Second), Stream: "stderr", Text: "# Bad file format reading the append only file"})
	r.Observations = []model.Observation{
		obs(t, "local", model.ObsContainerState, redisID, model.ContainerState{Status: "restarting", Restarting: true, RestartCount: 14}),
		obs(t, "local", model.ObsContainerState, backendID, model.ContainerState{Status: "running", Running: true, Health: "unhealthy"}),
		obs(t, "local", model.ObsContainerLogs, redisID, model.ContainerLogs{Tail: 500, Lines: lines}),
		obs(t, "local", model.ObsDockerEngine, "", model.DockerEngine{Host: "unix:///var/run/docker.sock", Version: "27.0"}),
	}
	r.Edges = []model.Edge{{From: backendID, To: redisID, Source: model.EdgeFromComposeDependsOn, Confidence: model.ConfidenceHigh}}
	r.Findings = []model.Finding{
		{ID: "f1", RuleID: "redis.aof-corruption", Title: "Redis AOF corruption", Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh,
			Role: model.RoleCause, Services: []model.ServiceID{redisID}, RootCause: true, Impacts: []string{"f2"}},
		{ID: "f2", RuleID: "app.connection-refused", Title: "Connections to a dependency refused", Severity: model.SeverityError, Confidence: model.ConfidenceHigh,
			Role: model.RoleSymptom, Services: []model.ServiceID{backendID}, CausedBy: []string{"f1"}, LinkReasons: []string{"backend depends on redis"}},
		{ID: "f3", RuleID: "docker.no-healthcheck", Title: "No health check", Severity: model.SeverityInfo, Confidence: model.ConfidenceHigh,
			Role: model.RoleEither, Services: []model.ServiceID{redisID}},
	}
	return r
}

type fakeBackend struct {
	mu        sync.Mutex
	report    model.Report
	err       error
	diagnoses int
	lastSel   Selection
}

func (f *fakeBackend) backend() Backend {
	return Backend{
		Targets: func(context.Context) (TargetList, error) {
			return TargetList{Targets: []TargetInfo{{Name: "local", Type: "local", Source: "builtin"}}}, nil
		},
		Diagnose: func(_ context.Context, sel Selection) (model.Report, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.diagnoses++
			f.lastSel = sel
			return f.report, f.err
		},
		Graph: func(context.Context, Selection) (model.Report, error) {
			r := f.report
			r.Edges = append(r.Edges, model.Edge{From: redisID, To: backendID, Source: model.EdgeFromNetwork, Confidence: model.ConfidenceLow})
			return r, nil
		},
		Snapshots: func() ([]SnapshotInfo, error) { return nil, nil },
		Compare: func(_ context.Context, from, to string) (model.Diff, error) {
			return model.Diff{From: model.DiffSide{Name: from}, To: model.DiffSide{Name: to}}, nil
		},
	}
}

type harness struct {
	t     *testing.T
	fake  *fakeBackend
	now   time.Time
	nowMu sync.Mutex
	cs    *sdk.ClientSession
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, fake: &fakeBackend{report: fixture(t)}, now: t0}
	s := New(Options{Backend: h.fake.backend(), Version: "test", RulesChecked: 15, Now: func() time.Time {
		h.nowMu.Lock()
		defer h.nowMu.Unlock()
		return h.now
	}})
	ctx := context.Background()
	st, ct := sdk.NewInMemoryTransports()
	ss, err := s.SDK().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close(); _ = ss.Wait() })
	h.cs = cs
	return h
}

func (h *harness) advance(d time.Duration) {
	h.nowMu.Lock()
	defer h.nowMu.Unlock()
	h.now = h.now.Add(d)
}

// call runs a tool and decodes its result; isErr reports a tool error, whose text is returned in msg.
func (h *harness) call(name string, args map[string]any, out any) (msg string, isErr bool) {
	h.t.Helper()
	res, err := h.cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		h.t.Fatalf("%s: %v", name, err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		return text, true
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			h.t.Fatalf("%s: decode %s: %v", name, text, err)
		}
	}
	return text, false
}

func TestToolsAreReadOnly(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	res, err := h.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"compare_snapshots", "diagnose", "get_dependency_graph", "get_findings", "get_logs", "inspect_service",
		"list_services", "list_snapshots", "list_targets", "scan_target"}
	var got []string
	for _, tl := range res.Tools {
		got = append(got, tl.Name)
		a := tl.Annotations
		if a == nil || !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint {
			t.Errorf("%s: annotations %+v, want read-only and non-destructive", tl.Name, a)
		}
		// No tool may take anything that looks like a command or host.
		raw, _ := json.Marshal(tl.InputSchema)
		for _, bad := range []string{`"command"`, `"cmd"`, `"exec"`, `"host"`, `"ssh"`} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s input schema has %s: %s", tl.Name, bad, raw)
			}
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("tools = %v, want %v", got, want)
	}
}

func TestDiagnose(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var out DiagnoseOutput
	if msg, isErr := h.call("diagnose", nil, &out); isErr {
		t.Fatal(msg)
	}
	if len(out.RootCauses) != 1 || out.RootCauses[0].RuleID != "redis.aof-corruption" {
		t.Fatalf("root causes = %+v", out.RootCauses)
	}
	if len(out.Explained) != 1 || out.Explained[0].Service != backendID || out.Explained[0].CausedBy[0] != "f1" {
		t.Errorf("explained = %+v", out.Explained)
	}
	if out.Hidden != 1 || len(out.Unexplained) != 0 {
		t.Errorf("hidden = %d unexplained = %d, want the info finding hidden", out.Hidden, len(out.Unexplained))
	}
	if !strings.Contains(out.Note, "candidates") || out.RulesChecked != 15 {
		t.Errorf("note %q rules %d", out.Note, out.RulesChecked)
	}

	var all FindingsOutput
	h.call("get_findings", map[string]any{"service": "redis"}, &all)
	if len(all.Findings) != 2 {
		t.Errorf("get_findings service=redis: %d findings, want 2 (min_severity defaults to info)", len(all.Findings))
	}
}

func TestServices(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var list ServiceList
	h.call("list_services", map[string]any{"problems_only": true, "query": "REDIS"}, &list)
	if list.Total != 2 || len(list.Services) != 1 {
		t.Fatalf("list = %+v", list)
	}
	s := list.Services[0]
	if s.Status != "restarting" || s.Restarts != 14 || s.Findings != 2 || s.WorstSeverity != model.SeverityCritical {
		t.Errorf("summary = %+v", s)
	}

	var d ServiceDetail
	if msg, isErr := h.call("inspect_service", map[string]any{"service": "backend"}, &d); isErr {
		t.Fatal(msg)
	}
	if d.Service.ID != backendID || len(d.DependsOn) != 1 || d.DependsOn[0].Service != redisID {
		t.Errorf("detail = %+v", d)
	}
	if _, ok := d.Observations[model.ObsContainerState]; !ok {
		t.Errorf("observations = %v, want container.state", d.Observations)
	}

	var r ServiceDetail
	h.call("inspect_service", map[string]any{"service": string(redisID)}, &r)
	if len(r.RecentLogs) != recentLogLines || r.Observations[model.ObsContainerLogs] != nil {
		t.Errorf("recent logs = %d, logs in observations = %v", len(r.RecentLogs), r.Observations[model.ObsContainerLogs] != nil)
	}

	var scan ScanOutput
	h.call("scan_target", nil, &scan)
	if len(scan.Docker) != 1 || scan.Summary != "2 services on 1 target(s): 1 running, 1 not running, 1 unhealthy." {
		t.Errorf("scan = %+v", scan)
	}
}

func TestLogs(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var out LogsOutput
	h.call("get_logs", map[string]any{"service": "shop-redis-1"}, &out)
	if out.Collected != 301 || len(out.Lines) != defaultLogLines || !strings.HasPrefix(out.Lines[len(out.Lines)-1].Text, "# Bad file") {
		t.Errorf("default: collected %d returned %d", out.Collected, len(out.Lines))
	}
	h.call("get_logs", map[string]any{"service": "shop-redis-1", "grep": "bad FILE", "ignore_case": true, "lines": 5}, &out)
	if out.Matched != 1 || len(out.Lines) != 1 || out.Lines[0].Source != "stderr" {
		t.Errorf("grep: %+v", out)
	}
	for _, args := range []map[string]any{
		{"service": "shop-redis-1", "lines": 501},
		{"service": "shop-redis-1", "grep": "("},
		{"service": "shop-redis-1", "grep": strings.Repeat("a", maxGrep+1)},
		{"service": "nope"},
		{"service": "shop-redis-1", "since": "-5m"},
		{"service": "shop-redis-1", "since": "200h"},
		{"service": "shop-redis-1", "targets": []string{"local"}, "env": "prod"},
	} {
		if msg, isErr := h.call("get_logs", args, nil); !isErr {
			t.Errorf("get_logs %v: want a tool error, got %s", args, msg)
		}
	}
}

func TestAmbiguousService(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.fake.report.Targets = append(h.fake.report.Targets, "prod")
	h.fake.report.Services = append(h.fake.report.Services, model.Service{ID: otherID, Target: "prod", Name: "shop-redis-1", Kind: model.KindContainer})
	msg, isErr := h.call("inspect_service", map[string]any{"service": "shop-redis-1"}, nil)
	if !isErr || !strings.Contains(msg, string(otherID)) || !strings.Contains(msg, string(redisID)) {
		t.Errorf("want an ambiguity error naming both IDs, got %q", msg)
	}
}

func TestReuseAndRefresh(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.call("list_services", nil, nil)
	h.call("get_logs", map[string]any{"service": "shop-redis-1"}, nil)
	if h.fake.diagnoses != 1 {
		t.Fatalf("diagnoses = %d, want 1 (reused within a minute)", h.fake.diagnoses)
	}
	h.call("diagnose", map[string]any{"refresh": true}, nil)
	h.call("diagnose", map[string]any{"since": "2h"}, nil) // another selection
	h.advance(reuseFor)
	h.call("diagnose", nil, nil)
	if h.fake.diagnoses != 4 {
		t.Errorf("diagnoses = %d, want 4", h.fake.diagnoses)
	}
	if h.fake.lastSel.Since != defaultWindow {
		t.Errorf("since = %s", h.fake.lastSel.Since)
	}
}

func TestGraph(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var g GraphOutput
	h.call("get_dependency_graph", nil, &g)
	if len(g.Edges) != 1 || len(g.Services) != 2 {
		t.Errorf("graph = %+v", g)
	}
	h.call("get_dependency_graph", map[string]any{"include_weak": true, "service": "redis"}, &g)
	if len(g.Edges) != 2 {
		t.Errorf("weak graph edges = %d, want 2", len(g.Edges))
	}
}

func TestBackendErrorsAreRedacted(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.fake.err = errors.New("dial: password=hunter2 rejected")
	msg, isErr := h.call("diagnose", nil, nil)
	if !isErr || strings.Contains(msg, "hunter2") {
		t.Errorf("error = %q, want a redacted tool error", msg)
	}
	if msg, isErr := h.call("compare_snapshots", map[string]any{"from": " "}, nil); !isErr {
		t.Errorf("compare_snapshots without from: %s", msg)
	}
}
