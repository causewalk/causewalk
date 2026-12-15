package report

import (
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

func hostReport(t *testing.T) model.Report {
	t.Helper()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	host, _ := model.NewServiceID("db1", model.KindHost, "db1")
	unit, _ := model.NewServiceID("db1", model.KindSystemd, "backup-db.service")
	r := model.NewReport("test", now)
	r.Targets = []string{"db1", "down"}
	r.Errors = []model.TargetError{{Target: "down", Stage: "connect", Message: "dial tcp: timeout"}}
	r.Services = []model.Service{
		{ID: host, Target: "db1", Name: "db1", Kind: model.KindHost, Type: "linux"},
		{ID: unit, Target: "db1", Name: "backup-db.service", Kind: model.KindSystemd, Type: "systemd",
			Meta: map[string]any{"unit": "backup@db.service", "description": "Nightly database backup"}},
	}
	facts, _ := model.NewObservation("db1", "linux", model.ObsHostFacts, host, now, model.HostFacts{OS: "Ubuntu 24.04 LTS", CPUs: 4})
	journal, _ := model.NewObservation("db1", "linux", model.ObsHostJournal, host, now, model.HostJournal{Entries: []model.JournalEntry{
		{At: now.Add(-10 * time.Minute), Priority: 3, Unit: "backup@db.service", Message: "pg_dump: connection refused"},
		{At: now.Add(-5 * time.Minute), Priority: 3, Identifier: "kernel", Message: "EXT4-fs error (device sda1)"},
	}})
	r.Observations = []model.Observation{facts, journal}
	r.Findings = []model.Finding{{ID: "f1", RuleID: "linux.unit-failed", Title: "systemd unit failed: backup@db.service",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Services: []model.ServiceID{unit}}}
	return r
}

func TestOutline(t *testing.T) {
	t.Parallel()
	r := hostReport(t)
	var got []string
	for _, e := range Outline(r, TextOptions{Now: r.GeneratedAt}) {
		got = append(got, strings.Repeat("  ", e.Depth)+e.Text)
	}
	want := []string{
		"db1",
		"    Linux host",
		"  failed systemd units",
		"    ✗ backup@db.service  failed",
		"down  ✗ connect failed",
		"  connect: dial tcp: timeout",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("outline:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestServiceTextForUnitAndHost(t *testing.T) {
	t.Parallel()
	r := hostReport(t)
	opt := ServiceOptions{Now: r.GeneratedAt, LogLines: 10}

	var unit strings.Builder
	if err := ServiceText(&unit, r, r.Services[1].ID, opt); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"systemd unit backup@db.service · target db1", "Unit:       Nightly database backup",
		"Findings (1)", "Journal errors (last 1 of 1)", "backup@db.service pg_dump: connection refused"} {
		if !strings.Contains(unit.String(), want) {
			t.Errorf("unit view missing %q:\n%s", want, unit.String())
		}
	}
	if strings.Contains(unit.String(), "EXT4") {
		t.Error("a unit's view must only show that unit's journal entries")
	}

	var host strings.Builder
	if err := LogsText(&host, r, r.Services[0].ID, opt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(host.String(), "kernel EXT4-fs error") || !strings.Contains(host.String(), "pg_dump") {
		t.Errorf("host logs should show the whole journal:\n%s", host.String())
	}

	var missing strings.Builder
	_ = ServiceText(&missing, r, "db1/container/gone", opt)
	if !strings.Contains(missing.String(), "not in this report") {
		t.Errorf("unknown service: %q", missing.String())
	}
}

func TestFindingCounts(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{{Severity: model.SeverityWarning}, {Severity: model.SeverityCritical}, {Severity: model.SeverityWarning}}
	if got := FindingCounts(fs, Style{}); got != "1 critical · 2 warnings" {
		t.Errorf("got %q", got)
	}
	if got := FindingCounts(nil, Style{}); got != "no findings" {
		t.Errorf("got %q", got)
	}
}

// Two compose projects can each show a "backend": the tree shows the
// container name instead, unless Compose derived it from project and service.
func TestOutlineContainerNames(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	r := model.NewReport("test", now)
	r.Targets = []string{"app"}
	svc := func(project, service, name string) model.Service {
		id, _ := model.NewServiceID("app", model.KindContainer, name)
		return model.Service{ID: id, Target: "app", Name: name, Kind: model.KindContainer, Project: project, ComposeService: service}
	}
	r.Services = []model.Service{
		svc("shop", "api", "shop-api-1"),                  // compose v2 default
		svc("shop", "worker", "shop_worker_1"),            // compose v1 default
		svc("reporting", "backend", "app-backend"),        // container_name
		svc("api", "backend", "1d961014565a_app-backend"), // left by a failed recreate
		svc("", "", "standalone-tool"),
	}
	var got []string
	for _, e := range Outline(r, TextOptions{Now: now}) {
		got = append(got, strings.TrimRight(strings.Repeat("  ", e.Depth)+e.Text, " "))
	}
	out := strings.Join(got, "\n")
	for _, want := range []string{
		"  api\n", "  worker\n",
		"  app-backend\n",
		"  1d961014565a_app-backend\n",
		"standalone-tool",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("outline lacks %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"shop-api-1", "shop_worker_1", "  backend\n"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("default compose name %s shown:\n%s", unwanted, out)
		}
	}
}

func TestLogLineTextLocation(t *testing.T) {
	t.Parallel()
	l := model.LogLine{At: time.Date(2026, 12, 15, 11, 3, 0, 0, time.UTC), Stream: "stdout", Text: "ready"}
	if got := LogLineText(l, Style{}); got != "Dec 15 11:03:00 ready" {
		t.Errorf("recorded zone: %q", got)
	}
	istanbul := time.FixedZone("+03", 3*60*60)
	if got := LogLineText(l, Style{Location: istanbul}); got != "Dec 15 14:03:00 ready" {
		t.Errorf("local zone: %q", got)
	}
}
