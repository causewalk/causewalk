package diagnostics

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/model"
)

// Rule is a declarative diagnostic rule loaded from YAML (ARCHITECTURE.md §7.1).
type Rule struct {
	ID             string           `yaml:"id"`
	Version        int              `yaml:"version"`
	Name           string           `yaml:"name"`
	Description    string           `yaml:"description"`
	Severity       model.Severity   `yaml:"severity"`
	Confidence     model.Confidence `yaml:"confidence"`
	Role           model.Role       `yaml:"role"`
	Tags           []string         `yaml:"tags"`
	Match          Match            `yaml:"match"`
	Recommendation []model.Step     `yaml:"-"`
	Verification   []model.Step     `yaml:"-"`
	References     []string         `yaml:"references"`

	// Source is where the rule was loaded from ("builtin:redis/aof-corruption.yaml").
	Source string `yaml:"-"`
	// Origin labels findings of rules that are not built in, e.g.
	// "community:acme" (see model.Finding.Origin); empty for built-in rules.
	Origin string `yaml:"-"`
	// Raw is the original YAML, for `rules show`.
	Raw []byte `yaml:"-"`
}

// Match selects services and the conditions they must meet.
//
// Semantics:
//   - service_type restricts the rule to services of these types (empty: any).
//   - all: every condition must hold.
//   - any: without "all", at least one condition must hold. With "all", "any" is
//     corroboration: if none of its conditions hold the finding is still raised,
//     with confidence lowered one level.
type Match struct {
	ServiceType StringList `yaml:"service_type"`
	// ExcludeServiceType skips services a more specific rule covers
	// (e.g. nginx for the generic connection-refused rule).
	ExcludeServiceType StringList  `yaml:"exclude_service_type"`
	All                []Condition `yaml:"all"`
	Any                []Condition `yaml:"any"`
}

// Condition is exactly one of logs, state or events.
type Condition struct {
	Logs   *LogsCond   `yaml:"logs"`
	State  *StateCond  `yaml:"state"`
	Events *EventsCond `yaml:"events"`

	line int
}

// TextMatch matches a line of text: any contains_any substring or any regex.
type TextMatch struct {
	ContainsAny []string   `yaml:"contains_any"`
	Regex       StringList `yaml:"regex"`
	IgnoreCase  bool       `yaml:"ignore_case"`

	regexps []*regexp.Regexp
}

// LogsCond matches log lines of the service.
type LogsCond struct {
	TextMatch `yaml:",inline"`
	// Within limits lines to this long before collection (default: the whole window).
	Within model.Duration `yaml:"within"`
	// Stream restricts to stdout or stderr.
	Stream string `yaml:"stream"`
}

// StateCond matches the container state.
type StateCond struct {
	Status       StringList `yaml:"status"`
	Health       StringList `yaml:"health"`
	ExitCode     *IntCmp    `yaml:"exit_code"`
	RestartCount *IntCmp    `yaml:"restart_count"`
	OOMKilled    *bool      `yaml:"oom_killed"`
	Running      *bool      `yaml:"running"`
	// ProbeOutput matches the output of the latest health probe.
	ProbeOutput *TextMatch `yaml:"probe_output"`
	// Error matches Docker's State.Error, set when the container could not be
	// started (e.g. "port is already allocated", missing mount source).
	Error *TextMatch `yaml:"error"`
}

// EventsCond matches lifecycle events inside their real coverage window.
type EventsCond struct {
	Action   StringList `yaml:"action"`
	MinCount int        `yaml:"min_count"`
	ExitCode *IntCmp    `yaml:"exit_code"`
	Health   StringList `yaml:"health"`
}

// StringList accepts a scalar or a sequence.
type StringList []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*s = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		var out []string
		if err := n.Decode(&out); err != nil {
			return err
		}
		*s = out
		return nil
	default:
		return fmt.Errorf("line %d: want a string or a list of strings", n.Line)
	}
}

// IntCmp compares an integer. A bare number means eq.
type IntCmp struct {
	Eq  *int `yaml:"eq"`
	Ne  *int `yaml:"ne"`
	Gt  *int `yaml:"gt"`
	Gte *int `yaml:"gte"`
	Lt  *int `yaml:"lt"`
	Lte *int `yaml:"lte"`
	// In / NotIn compare against a list, e.g. exit codes of a normal stop.
	In    []int `yaml:"in"`
	NotIn []int `yaml:"not_in"`
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (c *IntCmp) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var v int
		if err := n.Decode(&v); err != nil {
			return fmt.Errorf("line %d: want an integer or {eq|ne|gt|gte|lt|lte: N, in|not_in: [N...]}", n.Line)
		}
		c.Eq = &v
		return nil
	}
	type plain IntCmp
	var p plain
	if err := strictDecode(n, &p); err != nil {
		return err
	}
	*c = IntCmp(p)
	if c.Eq == nil && c.Ne == nil && c.Gt == nil && c.Gte == nil && c.Lt == nil && c.Lte == nil && c.In == nil && c.NotIn == nil {
		return fmt.Errorf("line %d: comparison needs at least one of eq, ne, gt, gte, lt, lte, in, not_in", n.Line)
	}
	if (c.In != nil && len(c.In) == 0) || (c.NotIn != nil && len(c.NotIn) == 0) {
		return fmt.Errorf("line %d: in / not_in need at least one value", n.Line)
	}
	return nil
}

// Holds reports whether v satisfies every comparison.
func (c *IntCmp) Holds(v int) bool {
	return (c.Eq == nil || v == *c.Eq) && (c.Ne == nil || v != *c.Ne) &&
		(c.Gt == nil || v > *c.Gt) && (c.Gte == nil || v >= *c.Gte) &&
		(c.Lt == nil || v < *c.Lt) && (c.Lte == nil || v <= *c.Lte) &&
		(c.In == nil || slices.Contains(c.In, v)) && (c.NotIn == nil || !slices.Contains(c.NotIn, v))
}

// String renders the comparison for evidence text.
func (c *IntCmp) String() string {
	var parts []string
	add := func(op string, p *int) {
		if p != nil {
			parts = append(parts, fmt.Sprintf("%s %d", op, *p))
		}
	}
	add("=", c.Eq)
	add("≠", c.Ne)
	add(">", c.Gt)
	add("≥", c.Gte)
	add("<", c.Lt)
	add("≤", c.Lte)
	if c.In != nil {
		parts = append(parts, fmt.Sprintf("in %v", c.In))
	}
	if c.NotIn != nil {
		parts = append(parts, fmt.Sprintf("not in %v", c.NotIn))
	}
	return strings.Join(parts, ", ")
}

// UnmarshalYAML records the line and enforces "exactly one of logs/state/events".
func (c *Condition) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: condition must be a mapping with one of logs, state, events", n.Line)
	}
	type plain Condition
	var p plain
	if err := strictDecode(n, &p); err != nil {
		return err
	}
	*c = Condition(p)
	c.line = n.Line
	set := 0
	for _, b := range []bool{c.Logs != nil, c.State != nil, c.Events != nil} {
		if b {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("line %d: condition must have exactly one of logs, state, events (has %d)", n.Line, set)
	}
	return nil
}

// stepYAML accepts "text" or {text, command}.
type stepYAML model.Step

func (s *stepYAML) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		s.Text = n.Value
		return nil
	}
	var p struct {
		Text    string `yaml:"text"`
		Command string `yaml:"command"`
	}
	if err := strictDecode(n, &p); err != nil {
		return err
	}
	s.Text, s.Command = p.Text, p.Command
	return nil
}

// ruleYAML is the on-disk shape (steps need custom decoding).
type ruleYAML struct {
	Rule           `yaml:",inline"`
	Recommendation []stepYAML `yaml:"recommendation"`
	Verification   []stepYAML `yaml:"verification"`
}

// strictDecode decodes a node rejecting unknown fields. yaml.v3's Node.Decode is
// not strict, so the node is re-encoded and decoded with KnownFields.
func strictDecode(n *yaml.Node, out any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		// Line numbers in err are relative to the fragment; anchor them to the file.
		return fmt.Errorf("at line %d: %s", n.Line, strings.TrimPrefix(err.Error(), "yaml: "))
	}
	return nil
}

var (
	ruleIDPattern   = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9]+(-[a-z0-9]+)*)+$`)
	typeNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	tagPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// lifecycleActions mirror the events the Docker provider keeps.
var lifecycleActions = map[string]bool{"start": true, "restart": true, "die": true, "oom": true, "kill": true, "stop": true, "health_status": true}

var containerStatuses = map[string]bool{"created": true, "running": true, "paused": true, "restarting": true, "removing": true, "exited": true, "dead": true}

var healthStatuses = map[string]bool{"starting": true, "healthy": true, "unhealthy": true}

// ParseRule parses and validates one rule file. source names it in errors.
func ParseRule(source string, data []byte) (*Rule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var ry ruleYAML
	if err := dec.Decode(&ry); err != nil {
		return nil, fmt.Errorf("%s: %s", source, strings.TrimPrefix(err.Error(), "yaml: "))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("%s: one rule per file (found a second YAML document)", source)
	}
	r := ry.Rule
	for _, s := range ry.Recommendation {
		r.Recommendation = append(r.Recommendation, model.Step(s))
	}
	for _, s := range ry.Verification {
		r.Verification = append(r.Verification, model.Step(s))
	}
	r.Source, r.Raw = source, data
	if r.Role == "" {
		r.Role = model.RoleEither
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return &r, nil
}

func (r *Rule) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if !ruleIDPattern.MatchString(r.ID) {
		fail("id %q: want <provider>.<kebab-name>, e.g. redis.aof-corruption", r.ID)
	}
	if r.Version < 1 {
		fail("version: must be >= 1")
	}
	if strings.TrimSpace(r.Name) == "" {
		fail("name: required")
	}
	if _, err := model.ParseSeverity(string(r.Severity)); err != nil {
		fail("severity: %v", err)
	}
	if _, err := model.ParseConfidence(string(r.Confidence)); err != nil {
		fail("confidence: %v", err)
	}
	if _, err := model.ParseRole(string(r.Role)); err != nil {
		fail("role: %v", err)
	}
	for _, t := range r.Tags {
		if !tagPattern.MatchString(t) {
			fail("tags: invalid tag %q", t)
		}
	}
	for _, t := range r.Match.ServiceType {
		if !typeNamePattern.MatchString(t) {
			fail("match.service_type: invalid type %q", t)
		}
	}
	for _, t := range r.Match.ExcludeServiceType {
		if !typeNamePattern.MatchString(t) {
			fail("match.exclude_service_type: invalid type %q", t)
		}
		if slices.Contains(r.Match.ServiceType, t) {
			fail("match: %q is both in service_type and exclude_service_type", t)
		}
	}
	if len(r.Match.All) == 0 && len(r.Match.Any) == 0 {
		fail("match: needs at least one condition in all or any")
	}
	for i := range r.Match.All {
		if err := r.Match.All[i].validate(); err != nil {
			fail("match.all[%d] (line %d): %v", i, r.Match.All[i].line, err)
		}
	}
	for i := range r.Match.Any {
		if err := r.Match.Any[i].validate(); err != nil {
			fail("match.any[%d] (line %d): %v", i, r.Match.Any[i].line, err)
		}
	}
	if len(r.Recommendation) == 0 {
		fail("recommendation: at least one step is required")
	}
	for i, s := range append(append([]model.Step{}, r.Recommendation...), r.Verification...) {
		if strings.TrimSpace(s.Text) == "" {
			fail("step %d: text is required", i)
		}
	}
	for _, ref := range r.References {
		if !strings.HasPrefix(ref, "https://") {
			fail("references: %q must be an https:// URL", ref)
		}
	}
	return errors.Join(errs...)
}

func (c *Condition) validate() error {
	switch {
	case c.Logs != nil:
		return c.Logs.validate()
	case c.State != nil:
		return c.State.validate()
	default:
		return c.Events.validate()
	}
}

func (t *TextMatch) validate(field string) error {
	if len(t.ContainsAny) == 0 && len(t.Regex) == 0 {
		return fmt.Errorf("%s: needs contains_any or regex", field)
	}
	for _, s := range t.ContainsAny {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("%s.contains_any: empty string would match every line", field)
		}
	}
	t.regexps = nil
	for _, expr := range t.Regex {
		if t.IgnoreCase && !strings.HasPrefix(expr, "(?i)") {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("%s.regex %q: %w", field, expr, err)
		}
		if re.MatchString("") {
			return fmt.Errorf("%s.regex %q matches the empty string, i.e. every line", field, expr)
		}
		t.regexps = append(t.regexps, re)
	}
	return nil
}

func (t *TextMatch) matches(text string) bool {
	hay := text
	if t.IgnoreCase {
		hay = strings.ToLower(text)
	}
	for _, s := range t.ContainsAny {
		if t.IgnoreCase {
			s = strings.ToLower(s)
		}
		if strings.Contains(hay, s) {
			return true
		}
	}
	for _, re := range t.regexps {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func (l *LogsCond) validate() error {
	if err := l.TextMatch.validate("logs"); err != nil {
		return err
	}
	if l.Within.Std() < 0 || (l.Within.Std() > 0 && l.Within.Std() < time.Second) {
		return errors.New("logs.within: must be at least 1s")
	}
	if l.Stream != "" && l.Stream != "stdout" && l.Stream != "stderr" {
		return fmt.Errorf("logs.stream %q: want stdout or stderr", l.Stream)
	}
	return nil
}

func (s *StateCond) validate() error {
	if len(s.Status) == 0 && len(s.Health) == 0 && s.ExitCode == nil && s.RestartCount == nil && s.OOMKilled == nil && s.Running == nil && s.ProbeOutput == nil && s.Error == nil {
		return errors.New("state: needs at least one of status, health, exit_code, restart_count, oom_killed, running, probe_output, error")
	}
	if s.Error != nil {
		if err := s.Error.validate("state.error"); err != nil {
			return err
		}
	}
	if s.ProbeOutput != nil {
		if err := s.ProbeOutput.validate("state.probe_output"); err != nil {
			return err
		}
	}
	for _, v := range s.Status {
		if !containerStatuses[v] {
			return fmt.Errorf("state.status %q: unknown container status", v)
		}
	}
	for _, v := range s.Health {
		if !healthStatuses[v] {
			return fmt.Errorf("state.health %q: want starting, healthy or unhealthy", v)
		}
	}
	return nil
}

func (e *EventsCond) validate() error {
	if len(e.Action) == 0 {
		return errors.New("events: action is required")
	}
	for _, a := range e.Action {
		if !lifecycleActions[a] {
			return fmt.Errorf("events.action %q: not a collected lifecycle event", a)
		}
	}
	if e.MinCount < 0 {
		return errors.New("events.min_count: must be >= 0")
	}
	for _, v := range e.Health {
		if !healthStatuses[v] {
			return fmt.Errorf("events.health %q: want starting, healthy or unhealthy", v)
		}
	}
	return nil
}
