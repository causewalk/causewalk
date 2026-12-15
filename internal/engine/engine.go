package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/graph"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/security"
	"github.com/causewalk/causewalk/internal/snapshot"
)

// Stages recorded in model.TargetError.
const (
	StageConnect  = "connect"
	StageDiscover = "discover"
	StageCollect  = "collect"
	StageDiagnose = "diagnose"
)

// Engine orchestrates providers across targets. Frontends only talk to the engine.
type Engine struct {
	providers []discovery.Provider
	settings  model.Settings
	version   string
	now       func() time.Time
	diag      *diagnostics.Engine
	// open opens a connection to a target; replaceable in tests.
	open func(ctx context.Context, t model.Target) (connection.Conn, error)
	ssh  connection.SSHOptions
	// ruleIssues explain rule repositories that were not loaded; every
	// diagnosed target gets them as gaps.
	ruleIssues []string
}

// Option configures an Engine.
type Option func(*Engine)

// WithClock sets the clock used to stamp reports.
func WithClock(now func() time.Time) Option { return func(e *Engine) { e.now = now } }

// WithSettings overrides the default settings.
func WithSettings(s model.Settings) Option { return func(e *Engine) { e.settings = s } }

// WithDiagnostics sets the rule engine used by Diagnose.
func WithDiagnostics(d *diagnostics.Engine) Option { return func(e *Engine) { e.diag = d } }

// WithRuleIssues reports rule repositories that could not be loaded as a
// gap on every diagnosed target: missing rules can hide findings.
func WithRuleIssues(issues []string) Option { return func(e *Engine) { e.ruleIssues = issues } }

// WithSSH sets how SSH targets are reached (local ~/.ssh, host key policy).
func WithSSH(o connection.SSHOptions) Option { return func(e *Engine) { e.ssh = o } }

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
	}
	e.open = e.openConn
	for _, o := range opts {
		o(e)
	}
	return e
}

func (e *Engine) openConn(ctx context.Context, t model.Target) (connection.Conn, error) {
	switch t.Connection.Type {
	case model.ConnLocal, model.ConnDockerContext:
		// Docker contexts resolve to a local socket; SSH contexts are rejected when dialing.
		return connection.NewLocal(), nil
	case model.ConnSSH:
		return connection.DialSSH(ctx, t.Connection.Host, e.ssh)
	default:
		return nil, fmt.Errorf("unknown connection type %q", t.Connection.Type)
	}
}

// ScanRequest selects what to scan.
type ScanRequest struct {
	Targets []model.Target
	// Window is how far back logs and events are collected (default 30m).
	Window time.Duration
	// LogTail caps log lines per service (default 500); negative disables logs.
	LogTail int
	// WeakEdges adds low-confidence edges from shared Docker networks (Graph only).
	WeakEdges bool
	// Config collects configuration observations (container.config) used by
	// snapshots and diffs.
	Config bool
	// Workspace and Environment label the report when targets come from a
	// causewalk.yaml environment.
	Workspace, Environment string
}

// Defaults for ScanRequest.
const (
	DefaultWindow  = 30 * time.Minute
	DefaultLogTail = 500
)

// Scan discovers services and collects observations on every target in parallel.
// Failures are recorded in the report; Scan itself only fails on invalid input.
func (e *Engine) Scan(ctx context.Context, req ScanRequest) (model.Report, error) {
	r := model.NewReport(e.version, e.now())
	r.Workspace, r.Environment = req.Workspace, req.Environment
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
			res := e.scanTarget(ctx, t, collectOptions(req, e.settings))
			if e.settings.RedactSecrets {
				res.redact()
			}
			results[i] = res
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

// RuleCount is the number of rules and detectors Diagnose runs.
func (e *Engine) RuleCount() int {
	if e.diag == nil {
		return 0
	}
	return len(e.diag.Rules()) + len(e.diag.Detectors())
}

// Diagnose scans like Scan, infers dependency edges and runs the rules and
// correlation on the redacted observations. Findings are sorted most severe first.
func (e *Engine) Diagnose(ctx context.Context, req ScanRequest) (model.Report, error) {
	if e.diag == nil {
		return model.Report{}, fmt.Errorf("diagnose: no rule engine configured")
	}
	r, err := e.Scan(ctx, req)
	if err != nil {
		return r, err
	}
	// Weak edges are never used for diagnosis: correlation ignores them anyway.
	e.inferEdges(&r, graph.Options{})
	r.Findings = e.diag.Diagnose(diagnostics.Input{Services: r.Services, Observations: r.Observations, Edges: r.Edges})
	for _, t := range r.Targets {
		for _, issue := range e.ruleIssues {
			r.Gaps = append(r.Gaps, model.CapabilityGap{Target: t, Provider: "rules", Check: "rule-repo", Reason: issue})
		}
	}
	if e.settings.RedactSecrets {
		redactDerived(&r)
	}
	return r, nil
}

// Snapshot diagnoses like Diagnose, with configuration observations, and
// returns the redacted result as a snapshot without logs, events or journal.
// It refuses to run with redaction turned off.
func (e *Engine) Snapshot(ctx context.Context, name string, req ScanRequest) (snapshot.Snapshot, error) {
	if !e.settings.RedactSecrets {
		return snapshot.Snapshot{}, errors.New("snapshot: redaction is turned off; snapshots are always redacted")
	}
	req.Config = true
	r, err := e.Diagnose(ctx, req)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	sn := snapshot.New(name, r)
	sn.Targets = req.Targets
	return sn, nil
}

// Diff compares two reports (snapshots or a live scan); see snapshot.Compare.
func (e *Engine) Diff(from, to snapshot.Side) model.Diff { return snapshot.Compare(from, to) }

// Graph scans like Scan and infers the dependency graph, without running rules.
func (e *Engine) Graph(ctx context.Context, req ScanRequest) (model.Report, error) {
	r, err := e.Scan(ctx, req)
	if err != nil {
		return r, err
	}
	e.inferEdges(&r, graph.Options{Weak: req.WeakEdges})
	if e.settings.RedactSecrets {
		redactDerived(&r)
	}
	return r, nil
}

func (e *Engine) inferEdges(r *model.Report, opt graph.Options) {
	edges, unresolved := graph.Infer(r.Services, r.Observations, opt)
	r.Edges = edges
	for _, u := range unresolved {
		target, _, _, _ := u.From.Parts()
		r.Gaps = append(r.Gaps, model.CapabilityGap{
			Target: target, Provider: "graph", Check: "dependency",
			Reason: u.String() + " (not running, scaled to zero, or ambiguous across projects)",
		})
	}
}

// redactDerived is a second pass over text derived from already redacted data
// (edge and finding evidence, link reasons, steps). Inputs were redacted in
// Scan; this guards against a rule or detector echoing something new, e.g. a
// regex group that spans a mask boundary.
func redactDerived(r *model.Report) {
	for i := range r.Edges {
		r.Edges[i].Evidence = security.String(r.Edges[i].Evidence)
	}
	for i := range r.Gaps {
		r.Gaps[i].Reason = security.String(r.Gaps[i].Reason)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		for j := range f.Evidence {
			f.Evidence[j].Text = security.String(f.Evidence[j].Text)
		}
		for j := range f.LinkReasons {
			f.LinkReasons[j] = security.String(f.LinkReasons[j])
		}
		for j := range f.Links {
			l := &f.Links[j]
			l.Reason = security.String(l.Reason)
			if l.Edge != nil {
				e := *l.Edge // do not alias the report's edges
				e.Evidence = security.String(e.Evidence)
				l.Edge = &e
			}
		}
		for _, steps := range [][]model.Step{f.Recommendation, f.Verification} {
			for j := range steps {
				steps[j].Text = security.String(steps[j].Text)
				steps[j].Command = security.String(steps[j].Command)
			}
		}
	}
}

type targetResult struct {
	services     []model.Service
	observations []model.Observation
	gaps         []model.CapabilityGap
	errors       []model.TargetError
}

// redact removes secrets from everything a target produced, before it can reach
// any renderer, snapshot or MCP client (AGENTS.md invariant 5). Observations whose
// payload cannot be parsed are dropped rather than passed through: fail closed.
func (res *targetResult) redact() {
	for i := range res.services {
		s := &res.services[i]
		s.Labels = security.StringMap(s.Labels)
		if s.Meta != nil {
			if m, ok := security.Value(s.Meta).(map[string]any); ok {
				s.Meta = m
			}
		}
	}
	kept := res.observations[:0]
	for _, o := range res.observations {
		if o.Kind == model.ObsContainerLogs {
			o = redactLogLines(o)
		}
		data, ok := security.JSON(o.Data)
		if !ok {
			res.gaps = append(res.gaps, model.CapabilityGap{
				Target: o.Target, Provider: o.Provider, Check: o.Kind,
				Reason: "observation dropped: payload could not be redacted",
			})
			continue
		}
		o.Data = data
		kept = append(kept, o)
	}
	res.observations = kept
	for i := range res.gaps {
		res.gaps[i].Reason = security.String(res.gaps[i].Reason)
	}
	for i := range res.errors {
		res.errors[i].Message = security.String(res.errors[i].Message)
	}
}

// redactLogLines masks secrets that span several lines of one log (a PEM key
// printed line by line). Per-string redaction in security.JSON runs afterwards.
// A payload that does not decode is left to security.JSON, which drops what it
// cannot parse.
func redactLogLines(o model.Observation) model.Observation {
	var logs model.ContainerLogs
	if err := o.Decode(&logs); err != nil {
		return o
	}
	texts := make([]string, len(logs.Lines))
	for i, l := range logs.Lines {
		texts[i] = l.Text
	}
	for i, t := range security.Lines(texts) {
		logs.Lines[i].Text = t
	}
	redone, err := model.NewObservation(o.Target, o.Provider, o.Kind, o.Service, o.At, logs)
	if err != nil {
		return o
	}
	return redone
}

func collectOptions(req ScanRequest, s model.Settings) discovery.CollectOptions {
	opt := discovery.CollectOptions{Concurrency: s.Concurrency, Window: req.Window, LogTail: req.LogTail, Config: req.Config}
	if opt.Window <= 0 {
		opt.Window = DefaultWindow
	}
	switch {
	case opt.LogTail == 0:
		opt.LogTail = DefaultLogTail
	case opt.LogTail < 0:
		opt.LogTail = 0
	}
	return opt
}

func (e *Engine) scanTarget(ctx context.Context, t model.Target, opt discovery.CollectOptions) targetResult {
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

	var enrichers []discovery.Provider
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
		if _, isE := p.(discovery.Enricher); isE {
			enrichers = append(enrichers, p)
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
			obs, gaps, err := c.Collect(ctx, t, conn, svcs, opt)
			res.gaps = append(res.gaps, gaps...)
			if err != nil {
				fail(StageCollect, fmt.Errorf("%s: %w", p.Name(), err))
				continue
			}
			res.observations = append(res.observations, obs...)
		}
	}
	// Enrichers run last so they see what every other provider found.
	for _, p := range enrichers {
		obs, gaps, err := p.(discovery.Enricher).Enrich(ctx, t, conn, res.services, res.observations, opt)
		res.gaps = append(res.gaps, gaps...)
		if err != nil {
			fail(StageCollect, fmt.Errorf("%s: %w", p.Name(), err))
			continue
		}
		res.observations = append(res.observations, obs...)
	}
	return res
}

// FollowLogs streams the log lines svc writes from now on, redacted line by
// line, until ctx is cancelled (a normal end, returning nil) or the stream
// ends. Connecting is bounded by the target timeout; following is not. It
// returns discovery.ErrFollowUnsupported when no provider can follow svc
// (Docker containers only for now).
func (e *Engine) FollowLogs(ctx context.Context, t model.Target, svc model.Service, emit func(model.LogLine)) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if svc.Target != t.Name {
		return fmt.Errorf("follow logs: service %s is not on target %s", svc.ID, t.Name)
	}
	connectCtx := ctx
	if timeout := e.settings.Timeout.Std(); timeout > 0 {
		var cancel context.CancelFunc
		connectCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	// Error text reaches the TUI like a scan's TargetError: redact it too.
	redactErr := func(err error) error {
		if err == nil || !e.settings.RedactSecrets {
			return err
		}
		return errors.New(security.String(err.Error()))
	}
	conn, err := e.open(connectCtx, t)
	if err != nil {
		return redactErr(fmt.Errorf("connect to %s: %w", t.Name, err))
	}
	defer conn.Close()

	for _, p := range e.providers {
		f, ok := p.(discovery.LogFollower)
		if !ok || !providerEnabled(t, p.Name()) {
			continue
		}
		applies, _, err := p.Applies(connectCtx, t, conn)
		if err != nil {
			return redactErr(fmt.Errorf("%s: %w", p.Name(), err))
		}
		if !applies {
			continue
		}
		var red security.LineRedactor
		err = f.FollowLogs(ctx, t, conn, svc, func(l model.LogLine) {
			if e.settings.RedactSecrets {
				l.Text = red.Line(l.Text)
			}
			emit(l)
		})
		if errors.Is(err, discovery.ErrFollowUnsupported) {
			continue
		}
		return redactErr(err)
	}
	return discovery.ErrFollowUnsupported
}

// providerEnabled: a target's providers list, or all providers; a
// Kubernetes target without a list is a cluster and runs only kubernetes.
func providerEnabled(t model.Target, name string) bool {
	if len(t.Providers) == 0 {
		return t.Kubernetes == nil || name == "kubernetes"
	}
	for _, p := range t.Providers {
		if p == name {
			return true
		}
	}
	return false
}

// UnreachableEverywhere reports whether every target in the report failed to connect,
// i.e. Causewalk saw nothing at all (CLI exit code 3).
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
