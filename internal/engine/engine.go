package engine

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Stages recorded in model.TargetError.
const (
	StageConnect  = "connect"
	StageDiscover = "discover"
	StageCollect  = "collect"
)

// Engine orchestrates providers across targets. Frontends only talk to the engine.
type Engine struct {
	providers []discovery.Provider
	settings  model.Settings
	version   string
	now       func() time.Time
	// open opens a connection to a target; replaceable in tests.
	open func(ctx context.Context, t model.Target) (connection.Conn, error)
}

// Option configures an Engine.
type Option func(*Engine)

// WithClock sets the clock used to stamp reports.
func WithClock(now func() time.Time) Option { return func(e *Engine) { e.now = now } }

// WithSettings overrides the default settings.
func WithSettings(s model.Settings) Option { return func(e *Engine) { e.settings = s } }

// WithOpener overrides how target connections are opened (tests).
func WithOpener(open func(context.Context, model.Target) (connection.Conn, error)) Option {
	return func(e *Engine) { e.open = open }
}

// New returns an engine using the given providers.
func New(version string, providers []discovery.Provider, opts ...Option) *Engine {
	e := &Engine{
		providers: providers,
		settings:  model.DefaultSettings(),
		version:   version,
		now:       time.Now,
		open:      openConn,
	}
	for _, o := range opts {
		o(e)
	}
	return e
}

func openConn(_ context.Context, t model.Target) (connection.Conn, error) {
	switch t.Connection.Type {
	case model.ConnLocal, model.ConnDockerContext:
		// Docker contexts resolve to a local socket; SSH contexts are rejected when dialing.
		return connection.NewLocal(), nil
	case model.ConnSSH:
		return nil, fmt.Errorf("SSH targets are not supported yet (planned for M1.3)")
	default:
		return nil, fmt.Errorf("unknown connection type %q", t.Connection.Type)
	}
}

// ScanRequest selects what to scan.
type ScanRequest struct {
	Targets []model.Target
}

// Scan discovers services and collects observations on every target in parallel.
// Failures are recorded in the report; Scan itself only fails on invalid input.
func (e *Engine) Scan(ctx context.Context, req ScanRequest) (model.Report, error) {
	r := model.NewReport(e.version, e.now())
	for _, t := range req.Targets {
		if err := t.Validate(); err != nil {
			return r, err
		}
		r.Targets = append(r.Targets, t.Name)
	}

	results := make([]targetResult, len(req.Targets))
	sem := make(chan struct{}, max(e.settings.Concurrency, 1))
	var wg sync.WaitGroup
	for i, t := range req.Targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = e.scanTarget(ctx, t)
		}()
	}
	wg.Wait()

	for _, res := range results {
		r.Services = append(r.Services, res.services...)
		r.Observations = append(r.Observations, res.observations...)
		r.Gaps = append(r.Gaps, res.gaps...)
		r.Errors = append(r.Errors, res.errors...)
	}
	sort.SliceStable(r.Services, func(i, j int) bool { return r.Services[i].ID < r.Services[j].ID })
	return r, nil
}

type targetResult struct {
	services     []model.Service
	observations []model.Observation
	gaps         []model.CapabilityGap
	errors       []model.TargetError
}

func (e *Engine) scanTarget(ctx context.Context, t model.Target) targetResult {
	var res targetResult
	fail := func(stage string, err error) {
		res.errors = append(res.errors, model.TargetError{Target: t.Name, Stage: stage, Message: err.Error()})
	}

	if timeout := e.settings.Timeout.Std(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	conn, err := e.open(ctx, t)
	if err != nil {
		fail(StageConnect, err)
		return res
	}
	defer conn.Close()

	for _, p := range e.providers {
		if !providerEnabled(t, p.Name()) {
			continue
		}
		ok, gaps, err := p.Applies(ctx, t, conn)
		res.gaps = append(res.gaps, gaps...)
		if err != nil {
			fail(StageConnect, err)
			continue
		}
		if !ok {
			continue
		}

		var svcs []model.Service
		if d, isD := p.(discovery.Discoverer); isD {
			s, gaps, err := d.Discover(ctx, t, conn)
			res.gaps = append(res.gaps, gaps...)
			if err != nil {
				fail(StageDiscover, fmt.Errorf("%s: %w", p.Name(), err))
				continue
			}
			svcs = s
			res.services = append(res.services, s...)
		}
		if c, isC := p.(discovery.Collector); isC {
			obs, gaps, err := c.Collect(ctx, t, conn, svcs, discovery.CollectOptions{Concurrency: e.settings.Concurrency})
			res.gaps = append(res.gaps, gaps...)
			if err != nil {
				fail(StageCollect, fmt.Errorf("%s: %w", p.Name(), err))
				continue
			}
			res.observations = append(res.observations, obs...)
		}
	}
	return res
}

func providerEnabled(t model.Target, name string) bool {
	if len(t.Providers) == 0 {
		return true
	}
	for _, p := range t.Providers {
		if p == name {
			return true
		}
	}
	return false
}

// UnreachableEverywhere reports whether every target in the report failed to connect,
// i.e. StackDoctor saw nothing at all (CLI exit code 3).
func UnreachableEverywhere(r model.Report) bool {
	if len(r.Targets) == 0 {
		return false
	}
	failed := map[string]bool{}
	for _, e := range r.Errors {
		if e.Stage == StageConnect {
			failed[e.Target] = true
		}
	}
	hasData := map[string]bool{}
	for _, s := range r.Services {
		hasData[s.Target] = true
	}
	for _, o := range r.Observations {
		hasData[o.Target] = true
	}
	for _, t := range r.Targets {
		if !failed[t] || hasData[t] {
			return false
		}
	}
	return true
}
