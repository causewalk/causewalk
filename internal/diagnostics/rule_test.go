package diagnostics

import (
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

const validRule = `
id: test.thing-broken
version: 1
name: Thing broken
severity: error
confidence: high
match:
  all:
    - logs: { contains_any: ["boom"] }
recommendation:
  - Fix it.
`

func TestParseRuleValid(t *testing.T) {
	t.Parallel()
	r, err := ParseRule("t.yaml", []byte(validRule))
	if err != nil {
		t.Fatal(err)
	}
	if r.Role != model.RoleEither || len(r.Recommendation) != 1 || r.Recommendation[0].Text != "Fix it." {
		t.Errorf("rule = %+v", r)
	}
}

func TestParseRuleErrors(t *testing.T) {
	t.Parallel()
	replace := func(old, new string) string { return strings.Replace(validRule, old, new, 1) }
	tests := []struct {
		name, yaml, wantErr string
	}{
		{"unknown top-level field", validRule + "severityy: critical\n", "severityy"},
		{"bad id", replace("test.thing-broken", "Thing Broken"), "id"},
		{"bad severity", replace("severity: error", "severity: fatal"), "severity"},
		{"bad confidence", replace("confidence: high", "confidence: sure"), "confidence"},
		{"no conditions", replace(`  all:
    - logs: { contains_any: ["boom"] }`, "  service_type: redis"), "at least one condition"},
		{"two kinds in one condition", replace(`- logs: { contains_any: ["boom"] }`, `- logs: { contains_any: ["boom"] }
      state: { status: running }`), "exactly one of logs, state, events"},
		{"unknown matcher", replace(`contains_any: ["boom"]`, `contains: ["boom"]`), "contains"},
		{"invalid regex", replace(`contains_any: ["boom"]`, `regex: "a(b"`), "regex"},
		{"regex matching everything", replace(`contains_any: ["boom"]`, `regex: ".*"`), "empty string"},
		{"empty contains", replace(`contains_any: ["boom"]`, `contains_any: [""]`), "empty string"},
		{"bad status", replace(`- logs: { contains_any: ["boom"] }`, `- state: { status: crashed }`), "unknown container status"},
		{"bad comparison", replace(`- logs: { contains_any: ["boom"] }`, `- state: { restart_count: { atleast: 3 } }`), "atleast"},
		{"empty in list", replace(`- logs: { contains_any: ["boom"] }`, `- state: { exit_code: { in: [] } }`), "in / not_in need at least one value"},
		{"empty state.error", replace(`- logs: { contains_any: ["boom"] }`, `- state: { error: { regex: [] } }`), "state.error: needs contains_any or regex"},
		{"empty comparison", replace(`- logs: { contains_any: ["boom"] }`, `- state: { restart_count: {} }`), "at least one of eq"},
		{"empty probe_output", replace(`- logs: { contains_any: ["boom"] }`, `- state: { probe_output: {} }`), "state.probe_output: needs contains_any or regex"},
		{"type both included and excluded", replace("match:\n", "match:\n  service_type: redis\n  exclude_service_type: redis\n"), "both in service_type and exclude_service_type"},
		{"event not collected", replace(`- logs: { contains_any: ["boom"] }`, `- events: { action: exec_start }`), "not a collected lifecycle event"},
		{"no recommendation", strings.Replace(validRule, "recommendation:\n  - Fix it.\n", "", 1), "recommendation"},
		{"http reference", validRule + "references: [\"http://example.com\"]\n", "https"},
		{"bad within", replace(`contains_any: ["boom"]`, `contains_any: ["boom"], within: soon`), "duration"},
		{"two documents", validRule + "---\n" + validRule, "one rule per file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseRule("t.yaml", []byte(tt.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) || !strings.HasPrefix(err.Error(), "t.yaml") {
				t.Errorf("error %q should start with the file name and mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestConditionErrorHasLine(t *testing.T) {
	t.Parallel()
	y := strings.Replace(validRule, `- logs: { contains_any: ["boom"] }`, `- state: { status: crashed }`, 1)
	_, err := ParseRule("t.yaml", []byte(y))
	if err == nil || !strings.Contains(err.Error(), "line 9") {
		t.Errorf("error should point at line 9: %v", err)
	}
}

// --- engine semantics -------------------------------------------------------

var now = time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)

func svc(name, typ string) model.Service {
	return model.Service{ID: model.MustServiceID("t", model.KindContainer, name), Target: "t", Name: name, Kind: model.KindContainer, Type: typ}
}

func observation(t *testing.T, s model.Service, kind string, payload any) model.Observation {
	t.Helper()
	o, err := model.NewObservation("t", "docker", kind, s.ID, now, payload)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func mustRule(t *testing.T, y string) *Rule {
	t.Helper()
	r, err := ParseRule("t.yaml", []byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAnyOnlyRequiresOne(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.oom
version: 1
name: OOM
severity: critical
confidence: high
match:
  any:
    - state: { oom_killed: true }
    - events: { action: oom }
recommendation: [Raise the memory limit.]
`)
	eng, err := New([]*Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	a, b := svc("a", "x"), svc("b", "x")
	in := Input{
		Services: []model.Service{a, b},
		Observations: []model.Observation{
			observation(t, a, model.ObsContainerState, model.ContainerState{Status: "exited", ExitCode: 137, OOMKilled: true}),
			observation(t, b, model.ObsContainerState, model.ContainerState{Status: "running", Running: true}),
		},
	}
	fs := eng.Diagnose(in)
	if len(fs) != 1 || fs[0].Services[0] != a.ID || fs[0].Confidence != model.ConfidenceHigh {
		t.Fatalf("findings = %+v", fs)
	}
	if fs[0].Evidence[0].Text != "container OOMKilled true" {
		t.Errorf("evidence = %q", fs[0].Evidence[0].Text)
	}
}

func TestLogsWithinStreamAndCase(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.refused
version: 1
name: Refused
severity: error
confidence: medium
match:
  all:
    - logs:
        regex: 'connection refused'
        ignore_case: true
        within: 5m
        stream: stderr
recommendation: [Check the dependency.]
`)
	eng, _ := New([]*Rule{r})
	a := svc("api", "spring-boot")
	logs := func(lines ...model.LogLine) Input {
		return Input{Services: []model.Service{a}, Observations: []model.Observation{
			observation(t, a, model.ObsContainerLogs, model.ContainerLogs{Lines: lines}),
		}}
	}
	cases := []struct {
		name string
		line model.LogLine
		want bool
	}{
		{"recent stderr", model.LogLine{At: now.Add(-time.Minute), Stream: "stderr", Text: "Connection REFUSED: redis:6379"}, true},
		{"too old", model.LogLine{At: now.Add(-10 * time.Minute), Stream: "stderr", Text: "connection refused"}, false},
		{"wrong stream", model.LogLine{At: now.Add(-time.Minute), Stream: "stdout", Text: "connection refused"}, false},
		{"no timestamp counts as recent", model.LogLine{Stream: "stderr", Text: "connection refused"}, true},
	}
	for _, c := range cases {
		if got := len(eng.Diagnose(logs(c.line))) == 1; got != c.want {
			t.Errorf("%s: matched=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestHealthOnlyWhileRunning(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.unhealthy
version: 1
name: Unhealthy
severity: error
confidence: high
match:
  all: [ { state: { health: unhealthy } } ]
recommendation: [Look at the probe.]
`)
	eng, _ := New([]*Rule{r})
	a := svc("a", "x")
	in := Input{Services: []model.Service{a}, Observations: []model.Observation{
		observation(t, a, model.ObsContainerState, model.ContainerState{Status: "exited", Health: "unhealthy"}),
	}}
	if fs := eng.Diagnose(in); len(fs) != 0 {
		t.Errorf("stale health of a stopped container must not match: %+v", fs)
	}
}

func TestEventsMinCountAndPartialHistory(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.flapping
version: 1
name: Flapping
severity: warning
confidence: medium
match:
  all: [ { events: { action: [die], min_count: 2, exit_code: { ne: 0 } } } ]
recommendation: [Investigate.]
`)
	eng, _ := New([]*Rule{r})
	a := svc("a", "x")
	one, two := 1, 0
	in := func(codes ...*int) Input {
		ev := model.ContainerEvents{Since: now.Add(-3 * time.Minute), Truncated: true}
		for _, c := range codes {
			ev.Events = append(ev.Events, model.ContainerEvent{At: now.Add(-time.Minute), Action: "die", ExitCode: c})
		}
		return Input{Services: []model.Service{a}, Observations: []model.Observation{observation(t, a, model.ObsContainerEvents, ev)}}
	}
	if fs := eng.Diagnose(in(&one, &two)); len(fs) != 0 {
		t.Errorf("only one non-zero die: %+v", fs)
	}
	fs := eng.Diagnose(in(&one, &one))
	if len(fs) != 1 || !strings.Contains(fs[0].Evidence[0].Text, "event history is partial") {
		t.Errorf("findings = %+v", fs)
	}
}

func TestMissingDataNeverMatches(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.not-running
version: 1
name: Not running
severity: error
confidence: high
match:
  all: [ { state: { running: false } } ]
recommendation: [Start it.]
`)
	eng, _ := New([]*Rule{r})
	if fs := eng.Diagnose(Input{Services: []model.Service{svc("a", "x")}}); len(fs) != 0 {
		t.Errorf("no observations must mean no findings: %+v", fs)
	}
}

type fakeDetector struct{}

func (fakeDetector) Info() DetectorInfo { return DetectorInfo{ID: "test.detector", Name: "Fake"} }
func (fakeDetector) Detect(s *Snapshot) []model.Finding {
	return []model.Finding{{RuleID: "test.detector", Severity: model.SeverityInfo, Services: []model.ServiceID{s.Services[0].ID}}}
}

func TestDetectorsAndOrdering(t *testing.T) {
	t.Parallel()
	r := mustRule(t, validRule)
	if _, err := New([]*Rule{r, r}); err == nil {
		t.Error("duplicate rule ids must be rejected")
	}
	eng, err := New([]*Rule{r}, fakeDetector{})
	if err != nil {
		t.Fatal(err)
	}
	a := svc("a", "x")
	fs := eng.Diagnose(Input{Services: []model.Service{a}, Observations: []model.Observation{
		observation(t, a, model.ObsContainerLogs, model.ContainerLogs{Lines: []model.LogLine{{Text: "boom"}}}),
	}})
	if len(fs) != 2 || fs[0].RuleID != "test.thing-broken" || fs[1].RuleID != "test.detector" {
		t.Errorf("want error finding before info detector finding: %+v", fs)
	}
}

func TestHealthEvidenceAndPlaceholder(t *testing.T) {
	t.Parallel()
	r := mustRule(t, `
id: test.unhealthy
version: 1
name: Unhealthy
severity: error
confidence: high
match:
  all: [ { state: { health: unhealthy } } ]
recommendation:
  - text: Read the probe output of <container>.
    command: docker inspect --format '{{json .State.Health}}' <container>
`)
	eng, _ := New([]*Rule{r})
	a := svc("secsis-mongo", "mongodb")
	in := Input{Services: []model.Service{a}, Observations: []model.Observation{
		observation(t, a, model.ObsContainerState, model.ContainerState{
			Status: "running", Running: true, Health: "unhealthy", FailingStreak: 12,
			LastProbeOutput: "MongoServerSelectionError: connect ECONNREFUSED 127.0.0.1:27017\n   at Timeout._onTimeout",
		}),
	}}
	fs := eng.Diagnose(in)
	if len(fs) != 1 {
		t.Fatalf("findings = %+v", fs)
	}
	wantEv := "container health unhealthy (12 failed checks in a row); last probe output: MongoServerSelectionError: connect ECONNREFUSED 127.0.0.1:27017 at Timeout._onTimeout"
	if fs[0].Evidence[0].Text != wantEv {
		t.Errorf("evidence = %q", fs[0].Evidence[0].Text)
	}
	step := fs[0].Recommendation[0]
	if step.Text != "Read the probe output of secsis-mongo." || step.Command != "docker inspect --format '{{json .State.Health}}' secsis-mongo" {
		t.Errorf("step = %+v", step)
	}
	if r.Recommendation[0].Command != "docker inspect --format '{{json .State.Health}}' <container>" {
		t.Error("the rule itself must not be modified")
	}
}

func TestIntCmpLists(t *testing.T) {
	t.Parallel()
	c := IntCmp{NotIn: []int{0, 143}}
	if c.Holds(0) || c.Holds(143) || !c.Holds(1) {
		t.Error("not_in")
	}
	c = IntCmp{In: []int{126, 127}}
	if !c.Holds(127) || c.Holds(1) {
		t.Error("in")
	}
	if c.String() != "in [126 127]" {
		t.Errorf("string = %q", c.String())
	}
}
