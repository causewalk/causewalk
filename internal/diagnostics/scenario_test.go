package diagnostics_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/graph"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/plugin"
	"github.com/causewalk/causewalk/internal/providers/docker"
	"github.com/causewalk/causewalk/internal/providers/endpoint"
	"github.com/causewalk/causewalk/internal/providers/kubernetes"
	"github.com/causewalk/causewalk/internal/providers/linux"
	"github.com/causewalk/causewalk/internal/providers/postgres"
	"github.com/causewalk/causewalk/internal/providers/redis"
	"github.com/causewalk/causewalk/pkg/sdk"
	"github.com/causewalk/causewalk/rules"
)

// Scenario files live in testdata/scenarios/<rule-id>/<case>/scenario.yaml.
// A case is positive when it expects findings and negative when expect is empty.
// Only findings of the scenario's own rule are compared, so adding rules never
// breaks other rules' scenarios.
//
// testdata/scenarios/correlation/<case>/ runs all rules plus edge inference and
// compares root causes and their impact chains instead (root_causes:).
const scenarioRoot = "../../testdata/scenarios"

type scenario struct {
	Description string           `yaml:"description"`
	Source      string           `yaml:"source"`
	CollectedAt time.Time        `yaml:"collected_at"`
	Services    []scenarioSvc    `yaml:"services"`
	Hosts       []scenarioHost   `yaml:"hosts"`
	Expect      []expectedResult `yaml:"expect"`
	RootCauses  []expectedRoot   `yaml:"root_causes"`
}

type expectedRoot struct {
	Rule    string   `yaml:"rule"`
	Service string   `yaml:"service"`
	Impacts []string `yaml:"impacts"` // impact chain after the root's own service, in order
}

type scenarioSvc struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
	// Kind is container (default) or endpoint (a declared service).
	Kind           string            `yaml:"kind"`
	Project        string            `yaml:"project"`
	ComposeService string            `yaml:"compose_service"`
	Labels         map[string]string `yaml:"labels"`
	State          map[string]any    `yaml:"state"`
	// Postgres is a postgres.status payload (public JSON field names).
	Postgres map[string]any `yaml:"postgres"`
	// Redis is a redis.status payload (public JSON field names).
	Redis map[string]any `yaml:"redis"`
	// Endpoint is an endpoint.check payload (public JSON field names).
	Endpoint map[string]any `yaml:"endpoint"`
	// Kubernetes is a k8s.workload payload (public JSON field names); it
	// makes the service a workload (kind workload) unless kind is set.
	Kubernetes map[string]any `yaml:"kubernetes"`
	// PluginFindings are plugin.finding observations of external plugins
	// (payload: sdk.Finding, public JSON field names).
	PluginFindings []struct {
		Provider string         `yaml:"provider"`
		Finding  map[string]any `yaml:"finding"`
	} `yaml:"plugin_findings"`
	Logs   []scenarioLog `yaml:"logs"`
	Events *struct {
		Since     string          `yaml:"since"`
		Truncated bool            `yaml:"truncated"`
		List      []scenarioEvent `yaml:"list"`
	} `yaml:"events"`
}

// scenarioHost is a Linux host: facts use the public JSON field names of
// model.HostFacts; journal entries have relative times.
type scenarioHost struct {
	Name    string         `yaml:"name"`
	Facts   map[string]any `yaml:"facts"`
	Journal []struct {
		At         string `yaml:"at"`
		Priority   int    `yaml:"priority"`
		Unit       string `yaml:"unit"`
		Identifier string `yaml:"identifier"`
		Message    string `yaml:"message"`
	} `yaml:"journal"`
}

type scenarioLog struct {
	At     string `yaml:"at"` // relative to collected_at, e.g. "-2m"
	Stream string `yaml:"stream"`
	Text   string `yaml:"text"`
}

type scenarioEvent struct {
	At       string `yaml:"at"`
	Action   string `yaml:"action"`
	ExitCode *int   `yaml:"exit_code"`
	Health   string `yaml:"health"`
}

type expectedResult struct {
	Service    string `yaml:"service"`
	Severity   string `yaml:"severity"`
	Confidence string `yaml:"confidence"`
}

func rel(t *testing.T, base time.Time, s string) time.Time {
	t.Helper()
	if s == "" {
		return base
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatalf("relative time %q: %v", s, err)
	}
	return base.Add(d)
}

func (sc scenario) input(t *testing.T) diagnostics.Input {
	t.Helper()
	const target = "scenario"
	var in diagnostics.Input
	obs := func(svc model.ServiceID, kind string, payload any) {
		o, err := model.NewObservation(target, "docker", kind, svc, sc.CollectedAt, payload)
		if err != nil {
			t.Fatal(err)
		}
		in.Observations = append(in.Observations, o)
	}
	for _, s := range sc.Services {
		kind, src := model.KindContainer, model.TypeFromImage
		if s.Kind != "" {
			kind, src = model.ServiceKind(s.Kind), model.TypeFromUser
		} else if s.Kubernetes != nil {
			kind = model.KindWorkload
		}
		id := model.MustServiceID(target, kind, s.Name)
		in.Services = append(in.Services, model.Service{
			ID: id, Target: target, Name: s.Name, Kind: kind, Type: s.Type, TypeSource: src,
			Project: s.Project, ComposeService: s.ComposeService, Labels: s.Labels,
		})
		for _, pf := range s.PluginFindings {
			var f sdk.Finding
			strictPayload(t, s.Name, pf.Finding, &f)
			o, err := model.NewObservation(target, pf.Provider, model.ObsPluginFinding, id, sc.CollectedAt, f)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
		if s.Kubernetes != nil {
			var w model.K8sWorkload
			strictPayload(t, s.Name, s.Kubernetes, &w)
			o, err := model.NewObservation(target, "kubernetes", model.ObsK8sWorkload, id, sc.CollectedAt, w)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
		if s.Endpoint != nil {
			var c model.EndpointCheck
			strictPayload(t, s.Name, s.Endpoint, &c)
			o, err := model.NewObservation(target, "endpoint", model.ObsEndpointCheck, id, sc.CollectedAt, c)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
		if s.State != nil {
			// YAML → JSON → model type, so scenarios use the public JSON field names.
			b, err := json.Marshal(s.State)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.DisallowUnknownFields()
			var st model.ContainerState
			if err := dec.Decode(&st); err != nil {
				t.Fatalf("service %s state: %v", s.Name, err)
			}
			obs(id, model.ObsContainerState, st)
		}
		if s.Postgres != nil {
			var st model.PostgresStatus
			strictPayload(t, s.Name, s.Postgres, &st)
			o, err := model.NewObservation(target, "postgres", model.ObsPostgresStatus, id, sc.CollectedAt, st)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
		if s.Redis != nil {
			var st model.RedisStatus
			strictPayload(t, s.Name, s.Redis, &st)
			o, err := model.NewObservation(target, "redis", model.ObsRedisStatus, id, sc.CollectedAt, st)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
		if s.Logs != nil {
			l := model.ContainerLogs{Since: sc.CollectedAt.Add(-30 * time.Minute), Tail: 500, Lines: []model.LogLine{}}
			for _, line := range s.Logs {
				stream := line.Stream
				if stream == "" {
					stream = "stdout"
				}
				l.Lines = append(l.Lines, model.LogLine{At: rel(t, sc.CollectedAt, line.At), Stream: stream, Text: line.Text})
			}
			obs(id, model.ObsContainerLogs, l)
		}
		if s.Events != nil {
			e := model.ContainerEvents{Since: rel(t, sc.CollectedAt, s.Events.Since), Until: sc.CollectedAt, Truncated: s.Events.Truncated, Events: []model.ContainerEvent{}}
			for _, ev := range s.Events.List {
				e.Events = append(e.Events, model.ContainerEvent{At: rel(t, sc.CollectedAt, ev.At), Action: ev.Action, ExitCode: ev.ExitCode, Health: ev.Health})
			}
			obs(id, model.ObsContainerEvents, e)
		}
	}
	for _, h := range sc.Hosts {
		hid := linux.HostServiceID(h.Name)
		in.Services = append(in.Services, model.Service{ID: hid, Target: h.Name, Name: h.Name, Kind: model.KindHost, Type: "linux"})
		var facts model.HostFacts
		if h.Facts != nil {
			b, err := json.Marshal(h.Facts)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&facts); err != nil {
				t.Fatalf("host %s facts: %v", h.Name, err)
			}
		}
		for _, u := range facts.FailedUnits {
			in.Services = append(in.Services, model.Service{ID: linux.UnitServiceID(h.Name, u.Name), Target: h.Name,
				Name: string(linux.UnitServiceID(h.Name, u.Name))[len(h.Name)+len("/systemd/"):], Kind: model.KindSystemd})
		}
		o, err := model.NewObservation(h.Name, "linux", model.ObsHostFacts, hid, sc.CollectedAt, facts)
		if err != nil {
			t.Fatal(err)
		}
		in.Observations = append(in.Observations, o)
		if h.Journal != nil {
			j := model.HostJournal{Since: sc.CollectedAt.Add(-30 * time.Minute), Limit: 200, Entries: []model.JournalEntry{}}
			for _, e := range h.Journal {
				prio := e.Priority
				if prio == 0 {
					prio = 3
				}
				j.Entries = append(j.Entries, model.JournalEntry{At: rel(t, sc.CollectedAt, e.At), Priority: prio,
					Unit: e.Unit, Identifier: e.Identifier, Message: e.Message})
			}
			o, err := model.NewObservation(h.Name, "linux", model.ObsHostJournal, hid, sc.CollectedAt, j)
			if err != nil {
				t.Fatal(err)
			}
			in.Observations = append(in.Observations, o)
		}
	}
	in.Edges, _ = graph.Infer(in.Services, in.Observations, graph.Options{})
	return in
}

// strictPayload converts a YAML payload to its model type via JSON, so
// scenarios use the public JSON field names; unknown fields are errors.
func strictPayload(t *testing.T, svc string, in map[string]any, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		t.Fatalf("service %s payload: %v", svc, err)
	}
}

func loadScenario(t *testing.T, path string) scenario {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	var sc scenario
	if err := dec.Decode(&sc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if sc.CollectedAt.IsZero() || sc.Description == "" {
		t.Fatalf("%s: description and collected_at are required", path)
	}
	return sc
}

func TestScenarios(t *testing.T) {
	t.Parallel()
	builtin, err := diagnostics.LoadFS(rules.Builtin(), "builtin")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := diagnostics.New(builtin, slices.Concat(docker.Detectors(), linux.Detectors(), postgres.Detectors(), redis.Detectors(), endpoint.Detectors(), kubernetes.Detectors(), plugin.Detectors())...)
	if err != nil {
		t.Fatal(err)
	}
	// Findings of plugin.findings carry the plugin's own rule IDs.
	builtinIDs := map[string]bool{}
	for _, r := range builtin {
		builtinIDs[r.ID] = true
	}
	for _, d := range eng.Detectors() {
		builtinIDs[d.Info().ID] = true
	}
	ownRule := func(ruleID string, fd model.Finding) bool {
		if ruleID == "plugin.findings" {
			return !builtinIDs[fd.RuleID]
		}
		return fd.RuleID == ruleID
	}

	positive, negative := map[string]int{}, map[string]int{}
	files, err := filepath.Glob(filepath.Join(scenarioRoot, "*", "*", "scenario.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		ruleID := filepath.Base(filepath.Dir(filepath.Dir(f)))
		caseName := filepath.Base(filepath.Dir(f))
		sc := loadScenario(t, f)
		if ruleID == correlationDir {
			t.Run(ruleID+"/"+caseName, func(t *testing.T) { checkCorrelation(t, eng, sc) })
			continue
		}
		if len(sc.RootCauses) > 0 {
			t.Errorf("%s: root_causes is only for %s/ scenarios", f, correlationDir)
		}
		if len(sc.Expect) > 0 {
			positive[ruleID]++
		} else {
			negative[ruleID]++
		}
		t.Run(ruleID+"/"+caseName, func(t *testing.T) {
			var got []string
			for _, fd := range eng.Diagnose(sc.input(t)) {
				if !ownRule(ruleID, fd) {
					continue
				}
				_, _, name, _ := fd.Services[0].Parts()
				got = append(got, fmt.Sprintf("%s %s %s", name, fd.Severity, fd.Confidence))
				if len(fd.Evidence) == 0 {
					t.Errorf("finding on %s has no evidence", name)
				}
			}
			var want []string
			for _, e := range sc.Expect {
				want = append(want, fmt.Sprintf("%s %s %s", e.Service, e.Severity, e.Confidence))
			}
			sort.Strings(got)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("%s\nfindings:\n  %s\nwant:\n  %s", sc.Description, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}

	// AGENTS.md §6: every rule ships with at least one positive and one negative scenario.
	ids := map[string]bool{}
	for _, r := range builtin {
		ids[r.ID] = true
	}
	for _, d := range eng.Detectors() {
		ids[d.Info().ID] = true
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	for _, id := range sorted {
		if positive[id] == 0 || negative[id] == 0 {
			t.Errorf("rule %s needs ≥1 positive and ≥1 negative scenario (has %d/%d) in %s/%s/",
				id, positive[id], negative[id], scenarioRoot, id)
		}
	}
	for id := range positive {
		if !ids[id] {
			t.Errorf("scenarios for unknown rule %s", id)
		}
	}
	for id := range negative {
		if !ids[id] {
			t.Errorf("scenarios for unknown rule %s", id)
		}
	}
}

const correlationDir = "correlation"

func checkCorrelation(t *testing.T, eng *diagnostics.Engine, sc scenario) {
	t.Helper()
	if len(sc.Expect) > 0 {
		t.Fatal("correlation scenarios use root_causes, not expect")
	}
	all := eng.Diagnose(sc.input(t))
	var got, want []string
	for _, root := range diagnostics.RankRootCauses(all) {
		chain := diagnostics.ImpactChain(root, all)
		var names []string
		for _, id := range chain[1:] {
			_, _, n, _ := id.Parts()
			names = append(names, n)
		}
		_, _, svc, _ := root.Services[0].Parts()
		got = append(got, fmt.Sprintf("%s@%s → [%s]", root.RuleID, svc, strings.Join(names, " ")))
	}
	for _, r := range sc.RootCauses {
		want = append(want, fmt.Sprintf("%s@%s → [%s]", r.Rule, r.Service, strings.Join(r.Impacts, " ")))
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		var all2 []string
		for _, f := range all {
			_, _, n, _ := f.Services[0].Parts()
			all2 = append(all2, fmt.Sprintf("%s@%s root=%t caused_by=%v", f.RuleID, n, f.RootCause, f.CausedBy))
		}
		t.Errorf("%s\nroot causes (ranked):\n  %s\nwant:\n  %s\nall findings:\n  %s", sc.Description,
			strings.Join(got, "\n  "), strings.Join(want, "\n  "), strings.Join(all2, "\n  "))
	}
}
