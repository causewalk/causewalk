package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// fakeProvider discovers one service per target, or fails to connect on targets in down.
type fakeProvider struct {
	down map[string]bool
}

func (f fakeProvider) Name() string { return "fake" }

func (f fakeProvider) Applies(_ context.Context, t model.Target, _ connection.Conn) (bool, []model.CapabilityGap, error) {
	if f.down[t.Name] {
		return false, nil, errors.New("daemon down")
	}
	return true, []model.CapabilityGap{{Target: t.Name, Provider: "fake", Check: "x", Reason: "no permission"}}, nil
}

func (f fakeProvider) Discover(_ context.Context, t model.Target, _ connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	return []model.Service{{ID: model.MustServiceID(t.Name, model.KindContainer, "svc"), Target: t.Name, Name: "svc", Kind: model.KindContainer}}, nil, nil
}

var _ discovery.Discoverer = fakeProvider{}

// enricher records what it was given and adds one observation per service.
type enricher struct {
	mu   sync.Mutex
	seen []int
}

func (*enricher) Name() string { return "enricher" }
func (*enricher) Applies(context.Context, model.Target, connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, nil, nil
}

func (e *enricher) Enrich(_ context.Context, t model.Target, _ connection.Conn, svcs []model.Service, _ []model.Observation, _ discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	e.mu.Lock()
	e.seen = append(e.seen, len(svcs))
	e.mu.Unlock()
	var out []model.Observation
	for _, s := range svcs {
		o, err := model.NewObservation(t.Name, "enricher", "test.enriched", s.ID, time.Unix(0, 0), map[string]string{"note": "password=Hunter2x"})
		if err != nil {
			return nil, nil, err
		}
		out = append(out, o)
	}
	return out, nil, nil
}

// TestEnricherRunsLast: an enricher listed before the discovering provider
// still sees its services, and what it adds is redacted like everything else.
func TestEnricherRunsLast(t *testing.T) {
	t.Parallel()
	en := &enricher{}
	e := New("test", []discovery.Provider{en, fakeProvider{}})
	r, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{localTarget("a")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(en.seen) != 1 || en.seen[0] != 1 {
		t.Fatalf("enricher saw %v services, want [1]", en.seen)
	}
	if len(r.Observations) != 1 || r.Observations[0].Kind != "test.enriched" {
		t.Fatalf("observations %+v", r.Observations)
	}
	if strings.Contains(string(r.Observations[0].Data), "Hunter2x") {
		t.Errorf("enriched observation not redacted: %s", r.Observations[0].Data)
	}
}

func localTarget(name string) model.Target {
	return model.Target{Name: name, Connection: model.ConnectionSpec{Type: model.ConnLocal}}
}

func TestScanPartialFailure(t *testing.T) {
	t.Parallel()
	e := New("test", []discovery.Provider{fakeProvider{down: map[string]bool{"b": true}}},
		WithClock(func() time.Time { return time.Unix(0, 0) }))
	r, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{
		localTarget("a"), localTarget("b"),
		{Name: "c", Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: "c"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Services) != 1 || r.Services[0].Target != "a" {
		t.Errorf("services = %+v", r.Services)
	}
	if len(r.Errors) != 2 || r.Errors[0].Target != "b" || r.Errors[1].Target != "c" || r.Errors[1].Stage != StageConnect {
		t.Errorf("errors = %+v", r.Errors)
	}
	if len(r.Gaps) != 1 {
		t.Errorf("gaps = %+v", r.Gaps)
	}
	if UnreachableEverywhere(r) {
		t.Error("target a succeeded, so not unreachable everywhere")
	}
}

func TestUnreachableEverywhere(t *testing.T) {
	t.Parallel()
	e := New("test", []discovery.Provider{fakeProvider{down: map[string]bool{"a": true, "b": true}}})
	r, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{localTarget("a"), localTarget("b")}})
	if err != nil {
		t.Fatal(err)
	}
	if !UnreachableEverywhere(r) {
		t.Errorf("all targets down should be unreachable everywhere: %+v", r.Errors)
	}
	if UnreachableEverywhere(model.Report{}) {
		t.Error("empty report must not count as unreachable")
	}
}

func TestScanRejectsInvalidTarget(t *testing.T) {
	t.Parallel()
	e := New("test", nil)
	if _, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{{Name: "bad name"}}}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestProviderFilter(t *testing.T) {
	t.Parallel()
	e := New("test", []discovery.Provider{fakeProvider{}})
	tgt := localTarget("a")
	tgt.Providers = []string{"linux"}
	r, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{tgt}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Services) != 0 {
		t.Errorf("disabled provider ran: %+v", r.Services)
	}
}

// leakyProvider emits secrets in every field the engine must redact.
type leakyProvider struct{}

func (leakyProvider) Name() string { return "leaky" }

func (leakyProvider) Applies(_ context.Context, t model.Target, _ connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, []model.CapabilityGap{{Target: t.Name, Provider: "leaky", Check: "x", Reason: "dial tcp://admin:hunter2@db failed"}}, nil
}

func (leakyProvider) Discover(_ context.Context, t model.Target, _ connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	return []model.Service{{
		ID: model.MustServiceID(t.Name, model.KindContainer, "db"), Target: t.Name, Name: "db", Kind: model.KindContainer,
		Labels: map[string]string{"causewalk.db-password": "hunter2"},
		Meta:   map[string]any{"env": map[string]any{"POSTGRES_PASSWORD": "hunter2", "POSTGRES_USER": "app"}},
	}}, nil, nil
}

func (leakyProvider) Collect(_ context.Context, t model.Target, _ connection.Conn, svcs []model.Service, _ discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	o, err := model.NewObservation(t.Name, "leaky", "container.logs", svcs[0].ID, time.Unix(0, 0),
		map[string]any{"lines": []string{"connecting to postgres://app:hunter2@db/x"}})
	bad := model.Observation{Target: t.Name, Provider: "leaky", Kind: "broken", Data: []byte(`{"text":"hunter2"`)}
	return []model.Observation{o, bad}, nil, err
}

func TestScanRedactsEverything(t *testing.T) {
	t.Parallel()
	e := New("test", []discovery.Provider{leakyProvider{}})
	r, err := e.Scan(context.Background(), ScanRequest{Targets: []model.Target{localTarget("a")}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "hunter2") {
		t.Fatalf("secret leaked into report: %s", out)
	}
	if !strings.Contains(string(out), `"POSTGRES_USER":"app"`) {
		t.Errorf("non-secret value lost: %s", out)
	}
	if len(r.Observations) != 1 {
		t.Errorf("unparseable observation must be dropped, got %d observations", len(r.Observations))
	}
}

// depProvider: "api" declares a dependency on "db" (found) and "ghost" (missing),
// and logs a connection error that contains a secret.
type depProvider struct{}

func (depProvider) Name() string { return "dep" }

func (depProvider) Applies(context.Context, model.Target, connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, nil, nil
}

func (depProvider) Discover(_ context.Context, t model.Target, _ connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	mk := func(name string, labels map[string]string) model.Service {
		return model.Service{ID: model.MustServiceID(t.Name, model.KindContainer, name), Target: t.Name, Name: name,
			Kind: model.KindContainer, Type: "node", Labels: labels}
	}
	return []model.Service{mk("api", map[string]string{"causewalk.depends-on": "db,ghost"}), mk("db", nil)}, nil, nil
}

func (depProvider) Collect(_ context.Context, t model.Target, _ connection.Conn, svcs []model.Service, _ discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	o, err := model.NewObservation(t.Name, "dep", model.ObsContainerLogs, svcs[0].ID, time.Unix(100, 0), model.ContainerLogs{
		Lines: []model.LogLine{{Stream: "stderr", Text: "connect ECONNREFUSED postgres://app:hunter2@db:5432"}},
	})
	return []model.Observation{o}, nil, err
}

func testDiag(t *testing.T) *diagnostics.Engine {
	t.Helper()
	r, err := diagnostics.ParseRule("t.yaml", []byte(`
id: app.connection-refused
version: 1
name: Refused
severity: error
confidence: medium
role: symptom
match: { all: [ { logs: { regex: 'ECONNREFUSED' } } ] }
recommendation: [Check the dependency.]
`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := diagnostics.New([]*diagnostics.Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDiagnose(t *testing.T) {
	t.Parallel()
	if _, err := New("test", nil).Diagnose(context.Background(), ScanRequest{}); err == nil {
		t.Error("Diagnose without a rule engine must fail")
	}
	e := New("test", []discovery.Provider{depProvider{}}, WithDiagnostics(testDiag(t)))
	if e.RuleCount() != 1 {
		t.Errorf("rule count = %d", e.RuleCount())
	}
	r, err := e.Diagnose(context.Background(), ScanRequest{Targets: []model.Target{localTarget("a")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Edges) != 1 || r.Edges[0].To != "a/container/db" {
		t.Errorf("edges = %+v", r.Edges)
	}
	if len(r.Gaps) != 1 || r.Gaps[0].Target != "a" || !strings.Contains(r.Gaps[0].Reason, `"ghost" not found`) {
		t.Errorf("gaps = %+v", r.Gaps)
	}
	if len(r.Findings) != 1 || r.Findings[0].RootCause {
		t.Errorf("a symptom with no failing dependency is reported but is not a root cause: %+v", r.Findings)
	}
	out, _ := json.Marshal(r)
	if strings.Contains(string(out), "hunter2") {
		t.Fatalf("findings were built from unredacted data: %s", out)
	}
}

// Targets are scanned in parallel, never more than settings.concurrency at
// once. Each open blocks until the test releases it, so the bound is checked
// without timing assumptions.
func TestScanBoundedConcurrency(t *testing.T) {
	t.Parallel()
	const limit, targets = 2, 7
	var (
		mu       sync.Mutex
		active   int
		maxSeen  int
		entered  = make(chan struct{}, targets)
		release  = make(chan struct{})
		openedBy = map[string]bool{}
	)
	open := func(ctx context.Context, tg model.Target) (connection.Conn, error) {
		mu.Lock()
		active++
		maxSeen = max(maxSeen, active)
		openedBy[tg.Name] = true
		mu.Unlock()
		entered <- struct{}{}
		<-release
		mu.Lock()
		active--
		mu.Unlock()
		return nil, errors.New("unreachable")
	}
	settings := model.DefaultSettings()
	settings.Concurrency = limit
	e := New("test", []discovery.Provider{fakeProvider{}}, WithOpener(open), WithSettings(settings))

	var req ScanRequest
	for i := range targets {
		req.Targets = append(req.Targets, localTarget(fmt.Sprintf("t%d", i)))
	}
	done := make(chan model.Report)
	go func() {
		r, _ := e.Scan(context.Background(), req)
		done <- r
	}()
	check := func() {
		mu.Lock()
		defer mu.Unlock()
		if active > limit {
			t.Errorf("%d targets open at once, limit %d", active, limit)
		}
	}
	// Fill the pool, then let one finish for every new one that starts.
	for range limit {
		<-entered
	}
	check()
	for range targets - limit {
		release <- struct{}{}
		<-entered
		check()
	}
	for range limit {
		release <- struct{}{}
	}
	r := <-done
	if maxSeen != limit {
		t.Errorf("max parallel opens %d, want %d (targets should run in parallel up to the limit)", maxSeen, limit)
	}
	if len(openedBy) != targets || len(r.Errors) != targets {
		t.Errorf("opened %d, errors %d; every target must be attempted and reported", len(openedBy), len(r.Errors))
	}
}
