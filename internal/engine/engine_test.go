package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/model"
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
		Labels: map[string]string{"stackdoctor.db-password": "hunter2"},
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
