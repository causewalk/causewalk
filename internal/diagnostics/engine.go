package diagnostics

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// maxEvidence caps evidence items per condition so findings stay readable.
const maxEvidence = 5

// Input is everything diagnostics may look at. Diagnostics are pure: no I/O and
// no clock; "now" is the time observations were collected.
type Input struct {
	Services     []model.Service
	Observations []model.Observation
	Edges        []model.Edge
}

// Detector is Go-coded diagnostic logic for what YAML rules cannot express.
// Implementations must be pure and deterministic.
type Detector interface {
	// Info describes the detector like a rule's header, for `rules list|show`.
	Info() DetectorInfo
	Detect(in *Snapshot) []model.Finding
}

// DetectorInfo is the metadata of a Go detector; the fields mean the same as in
// a YAML rule. Source names where the code lives.
type DetectorInfo struct {
	ID          string
	Name        string
	Description string
	Severity    model.Severity
	Confidence  model.Confidence
	Role        model.Role
	ServiceType []string
	Tags        []string
	Source      string
}

// Snapshot is the decoded, per-service view of an Input.
type Snapshot struct {
	Services []model.Service
	Edges    []model.Edge
	State    map[model.ServiceID]Observed[model.ContainerState]
	Logs     map[model.ServiceID]Observed[model.ContainerLogs]
	Events   map[model.ServiceID]Observed[model.ContainerEvents]
	// Host and Journal are keyed by the host service of a Linux target.
	Host    map[model.ServiceID]Observed[model.HostFacts]
	Journal map[model.ServiceID]Observed[model.HostJournal]
	// Postgres is keyed by the PostgreSQL service (provider postgres).
	Postgres map[model.ServiceID]Observed[model.PostgresStatus]
	// Redis is keyed by the Redis service (provider redis).
	Redis map[model.ServiceID]Observed[model.RedisStatus]
	// Endpoint is keyed by the declared service (provider endpoint).
	Endpoint map[model.ServiceID]Observed[model.EndpointCheck]
	// PluginFindings are the plugin.finding observations of external
	// plugins, still encoded: the plugin.findings detector validates them.
	PluginFindings []model.Observation
	// K8s is keyed by the Kubernetes workload (provider kubernetes).
	K8s map[model.ServiceID]Observed[model.K8sWorkload]
}

// Observed is a decoded observation payload with its collection time.
type Observed[T any] struct {
	At   time.Time
	Data T
}

// NewSnapshot decodes the observations diagnostics understand. Undecodable or
// unknown observations are ignored: missing data makes conditions false, never true.
func NewSnapshot(in Input) *Snapshot {
	s := &Snapshot{
		Services: in.Services,
		Edges:    in.Edges,
		State:    map[model.ServiceID]Observed[model.ContainerState]{},
		Logs:     map[model.ServiceID]Observed[model.ContainerLogs]{},
		Events:   map[model.ServiceID]Observed[model.ContainerEvents]{},
		Host:     map[model.ServiceID]Observed[model.HostFacts]{},
		Journal:  map[model.ServiceID]Observed[model.HostJournal]{},
		Postgres: map[model.ServiceID]Observed[model.PostgresStatus]{},
		Redis:    map[model.ServiceID]Observed[model.RedisStatus]{},
		Endpoint: map[model.ServiceID]Observed[model.EndpointCheck]{},
		K8s:      map[model.ServiceID]Observed[model.K8sWorkload]{},
	}
	for _, o := range in.Observations {
		if o.Service == "" {
			continue
		}
		switch o.Kind {
		case model.ObsContainerState:
			decodeInto(o, s.State)
		case model.ObsContainerLogs:
			decodeInto(o, s.Logs)
		case model.ObsContainerEvents:
			decodeInto(o, s.Events)
		case model.ObsHostFacts:
			decodeInto(o, s.Host)
		case model.ObsHostJournal:
			decodeInto(o, s.Journal)
		case model.ObsPostgresStatus:
			decodeInto(o, s.Postgres)
		case model.ObsRedisStatus:
			decodeInto(o, s.Redis)
		case model.ObsEndpointCheck:
			decodeInto(o, s.Endpoint)
		case model.ObsK8sWorkload:
			decodeInto(o, s.K8s)
		case model.ObsPluginFinding:
			s.PluginFindings = append(s.PluginFindings, o)
		}
	}
	return s
}

func decodeInto[T any](o model.Observation, m map[model.ServiceID]Observed[T]) {
	var v T
	if err := o.Decode(&v); err != nil {
		return
	}
	if prev, ok := m[o.Service]; ok && prev.At.After(o.At) {
		return // keep the newest
	}
	m[o.Service] = Observed[T]{At: o.At, Data: v}
}

// Engine evaluates rules and detectors.
type Engine struct {
	rules     []*Rule
	detectors []Detector
}

// New returns an engine. Rule and detector IDs must be unique.
func New(rules []*Rule, detectors ...Detector) (*Engine, error) {
	seen := map[string]string{}
	for _, r := range rules {
		if prev, ok := seen[r.ID]; ok {
			return nil, fmt.Errorf("duplicate rule id %q in %s and %s", r.ID, prev, r.Source)
		}
		seen[r.ID] = r.Source
	}
	for _, d := range detectors {
		id := d.Info().ID
		if !ruleIDPattern.MatchString(id) {
			return nil, fmt.Errorf("detector id %q: want <provider>.<kebab-name>", id)
		}
		if prev, ok := seen[id]; ok {
			return nil, fmt.Errorf("duplicate rule id %q: detector clashes with %s", id, prev)
		}
		seen[id] = "detector"
	}
	return &Engine{rules: rules, detectors: detectors}, nil
}

// Rules returns the loaded rules.
func (e *Engine) Rules() []*Rule { return e.rules }

// Detectors returns the registered detectors.
func (e *Engine) Detectors() []Detector { return e.detectors }

// Diagnose runs every rule against every service and every detector once, then
// correlates the findings along in.Edges. The result is deterministic: sorted by
// severity (desc), rule id, services.
func (e *Engine) Diagnose(in Input) []model.Finding {
	snap := NewSnapshot(in)
	var out []model.Finding
	for _, svc := range snap.Services {
		for _, r := range e.rules {
			if f, ok := r.evaluate(svc, snap); ok {
				out = append(out, f)
			}
		}
	}
	for _, d := range e.detectors {
		out = append(out, d.Detect(snap)...)
	}
	SortFindings(out)
	return Correlate(out, in.Edges)
}

// SortFindings orders findings deterministically: most severe first.
func SortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return fmt.Sprint(a.Services) < fmt.Sprint(b.Services)
	})
}

func (r *Rule) evaluate(svc model.Service, snap *Snapshot) (model.Finding, bool) {
	if len(r.Match.ServiceType) > 0 && !slices.Contains(r.Match.ServiceType, svc.Type) {
		return model.Finding{}, false
	}
	if slices.Contains(r.Match.ExcludeServiceType, svc.Type) {
		return model.Finding{}, false
	}
	var evidence []model.Evidence
	for i := range r.Match.All {
		ev, ok := r.Match.All[i].eval(svc.ID, snap)
		if !ok {
			return model.Finding{}, false
		}
		evidence = append(evidence, ev...)
	}
	confidence := r.Confidence
	if len(r.Match.Any) > 0 {
		anyHeld := false
		for i := range r.Match.Any {
			if ev, ok := r.Match.Any[i].eval(svc.ID, snap); ok {
				anyHeld = true
				evidence = append(evidence, ev...)
			}
		}
		switch {
		case !anyHeld && len(r.Match.All) == 0:
			return model.Finding{}, false
		case !anyHeld:
			confidence = lower(confidence)
		}
	}
	return model.Finding{
		ID:             model.FindingID(r.ID, []model.ServiceID{svc.ID}),
		RuleID:         r.ID,
		Title:          r.Name,
		Severity:       r.Severity,
		Confidence:     confidence,
		Role:           r.Role,
		Services:       []model.ServiceID{svc.ID},
		Evidence:       evidence,
		Recommendation: FillSteps(r.Recommendation, svc),
		Verification:   FillSteps(r.Verification, svc),
		Origin:         r.Origin,
	}, true
}

// PlaceholderContainer in a rule's step text or command is replaced with the
// container name of the service the finding is about.
const PlaceholderContainer = "<container>"

// FillSteps returns a copy of steps with PlaceholderContainer filled in for svc.
func FillSteps(steps []model.Step, svc model.Service) []model.Step {
	if svc.Kind != model.KindContainer || svc.Name == "" {
		return steps
	}
	out := make([]model.Step, len(steps))
	for i, st := range steps {
		st.Text = strings.ReplaceAll(st.Text, PlaceholderContainer, svc.Name)
		st.Command = strings.ReplaceAll(st.Command, PlaceholderContainer, svc.Name)
		out[i] = st
	}
	return out
}

func lower(c model.Confidence) model.Confidence {
	if i := c.Rank(); i > 0 {
		return model.Confidences[i-1]
	}
	return c
}

func (c *Condition) eval(id model.ServiceID, snap *Snapshot) ([]model.Evidence, bool) {
	switch {
	case c.Logs != nil:
		o, ok := snap.Logs[id]
		if !ok {
			return nil, false
		}
		return c.Logs.eval(id, o)
	case c.State != nil:
		o, ok := snap.State[id]
		if !ok {
			return nil, false
		}
		return c.State.eval(id, o)
	default:
		o, ok := snap.Events[id]
		if !ok {
			return nil, false
		}
		return c.Events.eval(id, o)
	}
}

func (l *LogsCond) eval(id model.ServiceID, o Observed[model.ContainerLogs]) ([]model.Evidence, bool) {
	var cutoff time.Time
	if w := l.Within.Std(); w > 0 {
		cutoff = o.At.Add(-w)
	}
	var matched []model.LogLine
	for _, line := range o.Data.Lines {
		if l.Stream != "" && line.Stream != l.Stream {
			continue
		}
		if !cutoff.IsZero() && !line.At.IsZero() && line.At.Before(cutoff) {
			continue
		}
		if l.matches(line.Text) {
			matched = append(matched, line)
		}
	}
	if len(matched) == 0 {
		return nil, false
	}
	if len(matched) > maxEvidence {
		matched = matched[len(matched)-maxEvidence:] // most recent
	}
	ev := make([]model.Evidence, len(matched))
	for i, line := range matched {
		ev[i] = model.Evidence{Service: id, Source: "logs", At: line.At, Text: line.Text}
	}
	return ev, true
}

func (s *StateCond) eval(id model.ServiceID, o Observed[model.ContainerState]) ([]model.Evidence, bool) {
	st := o.Data
	var facts []string
	check := func(ok bool, fact string) bool {
		if ok {
			facts = append(facts, fact)
		}
		return ok
	}
	if len(s.Status) > 0 && !check(slices.Contains(s.Status, st.Status), "status "+st.Status) {
		return nil, false
	}
	if len(s.Health) > 0 && !check(st.Running && slices.Contains(s.Health, st.Health), healthFact(st, s.ProbeOutput == nil)) {
		return nil, false
	}
	if s.ExitCode != nil && !check(s.ExitCode.Holds(st.ExitCode), fmt.Sprintf("exit code %d", st.ExitCode)) {
		return nil, false
	}
	if s.RestartCount != nil && !check(s.RestartCount.Holds(st.RestartCount), fmt.Sprintf("restart count %d", st.RestartCount)) {
		return nil, false
	}
	if s.OOMKilled != nil && !check(st.OOMKilled == *s.OOMKilled, fmt.Sprintf("OOMKilled %t", st.OOMKilled)) {
		return nil, false
	}
	if s.Running != nil && !check(st.Running == *s.Running, fmt.Sprintf("running %t", st.Running)) {
		return nil, false
	}
	if s.Error != nil && !check(st.Error != "" && s.Error.matches(st.Error), "start error: "+probeText(st.Error)) {
		return nil, false
	}
	if s.ProbeOutput != nil && !check(st.LastProbeOutput != "" && s.ProbeOutput.matches(st.LastProbeOutput), "last probe output: "+probeText(st.LastProbeOutput)) {
		return nil, false
	}
	return []model.Evidence{{Service: id, Source: "state", At: o.At, Text: "container " + strings.Join(facts, ", ")}}, true
}

// maxProbeText bounds the probe output quoted in evidence.
const maxProbeText = 300

// healthFact describes the health state with what Docker recorded about the
// probe: how many checks failed in a row and (unless a probe_output condition
// quotes it anyway) what the last one printed.
func healthFact(st model.ContainerState, withOutput bool) string {
	fact := "health " + st.Health
	if st.FailingStreak > 0 {
		fact += fmt.Sprintf(" (%d failed checks in a row)", st.FailingStreak)
	}
	if out := probeText(st.LastProbeOutput); withOutput && out != "" && st.Health != "healthy" {
		fact += "; last probe output: " + out
	}
	return fact
}

// probeText puts probe output on one line and bounds it.
func probeText(s string) string {
	out := strings.Join(strings.Fields(s), " ")
	if r := []rune(out); len(r) > maxProbeText {
		out = string(r[:maxProbeText-1]) + "…"
	}
	return out
}

func (e *EventsCond) eval(id model.ServiceID, o Observed[model.ContainerEvents]) ([]model.Evidence, bool) {
	var matched []model.ContainerEvent
	for _, ev := range o.Data.Events {
		if !slices.Contains(e.Action, ev.Action) {
			continue
		}
		if e.ExitCode != nil && (ev.ExitCode == nil || !e.ExitCode.Holds(*ev.ExitCode)) {
			continue
		}
		if len(e.Health) > 0 && !slices.Contains(e.Health, ev.Health) {
			continue
		}
		matched = append(matched, ev)
	}
	need := max(e.MinCount, 1)
	if len(matched) < need {
		return nil, false
	}
	text := fmt.Sprintf("%d × %s event(s) since %s", len(matched), strings.Join(e.Action, "/"), o.Data.Since.Format(time.RFC3339))
	if o.Data.Truncated {
		text += " (event history is partial)"
	}
	return []model.Evidence{{Service: id, Source: "events", At: matched[len(matched)-1].At, Text: text}}, true
}
