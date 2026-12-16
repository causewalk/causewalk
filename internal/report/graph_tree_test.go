package report

import (
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

func TestGraphTree(t *testing.T) {
	t.Parallel()
	r := model.NewReport("test", time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC))
	r.Targets = []string{"app"}
	id := func(name string) model.ServiceID { return model.MustServiceID("app", model.KindContainer, name) }
	for _, n := range []string{"ui", "api", "report", "db", "queue", "worker", "tool"} {
		r.Services = append(r.Services, model.Service{ID: id(n), Target: "app", Name: n, Kind: model.KindContainer, TypeSource: model.TypeUnknown})
	}
	edge := func(from, to string, src model.EdgeSource, c model.Confidence) model.Edge {
		return model.Edge{From: id(from), To: id(to), Source: src, Confidence: c, Evidence: from + " → " + to}
	}
	r.Edges = []model.Edge{
		edge("ui", "api", model.EdgeFromComposeDependsOn, model.ConfidenceHigh),
		edge("api", "db", model.EdgeFromEnvVar, model.ConfidenceMedium),
		edge("report", "api", model.EdgeFromEnvVar, model.ConfidenceMedium), // api is shared
		edge("report", "db", model.EdgeFromEnvVar, model.ConfidenceMedium),
		edge("queue", "worker", model.EdgeFromTCPObserved, model.ConfidenceMedium), // a cycle with no entry point
		edge("worker", "queue", model.EdgeFromTCPObserved, model.ConfidenceMedium),
	}
	r.Findings = []model.Finding{{ID: "f1", RuleID: "x", Severity: model.SeverityCritical, RootCause: true, Services: []model.ServiceID{id("db")}}}

	var b strings.Builder
	if err := GraphTree(&b, r, GraphOptions{}); err != nil {
		t.Fatal(err)
	}
	want := `Target: app

  report
  ├── api  env_var medium
  │   └── ‼ db ← likely root cause  env_var medium
  └── ‼ db ← likely root cause  env_var medium

  ui
  └── api ↑ above  compose_depends_on high

  queue
  └── worker  tcp_observed medium
      └── ↺ queue (cycle)  tcp_observed medium

  No known dependencies: tool
`
	if got := b.String(); !strings.HasPrefix(got, want) {
		t.Errorf("tree:\n%s\nwant prefix:\n%s", got, want)
	}

	b.Reset()
	if err := GraphTree(&b, r, GraphOptions{Evidence: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "  ├── api  env_var medium\n  │     report → api\n  │   └── ") {
		t.Errorf("evidence not under its edge:\n%s", b.String())
	}
}
