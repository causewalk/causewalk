package diagnostics

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func finding(rule, service string, sev model.Severity, role model.Role, at time.Time) model.Finding {
	id := model.MustServiceID("t", model.KindContainer, service)
	return model.Finding{
		ID: model.FindingID(rule, []model.ServiceID{id}), RuleID: rule, Title: rule,
		Severity: sev, Confidence: model.ConfidenceHigh, Role: role, Services: []model.ServiceID{id},
		Evidence: []model.Evidence{{Service: id, Source: "logs", At: at}},
	}
}

func edge(from, to string, src model.EdgeSource) model.Edge {
	return model.Edge{
		From: model.MustServiceID("t", model.KindContainer, from), To: model.MustServiceID("t", model.KindContainer, to),
		Source: src, Confidence: src.DefaultConfidence(), Evidence: from + " depends_on " + to,
	}
}

func byRule(fs []model.Finding, rule, service string) model.Finding {
	for _, f := range fs {
		if f.RuleID == rule && strings.HasSuffix(string(f.Services[0]), "/"+service) {
			return f
		}
	}
	return model.Finding{}
}

// The PRD story: nginx 502 ← backend unhealthy/connection refused ← redis restart loop ← AOF corruption.
func TestCorrelateChain(t *testing.T) {
	t.Parallel()
	t0 := now.Add(-5 * time.Minute)
	fs := []model.Finding{
		finding("redis.aof-corruption", "redis", model.SeverityCritical, model.RoleCause, t0),
		finding("docker.restart-loop", "redis", model.SeverityError, model.RoleSymptom, t0.Add(time.Second)),
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, t0.Add(4*time.Second)),
		finding("docker.unhealthy", "backend", model.SeverityError, model.RoleEither, t0.Add(30*time.Second)),
		finding("nginx.upstream-unavailable", "nginx", model.SeverityError, model.RoleSymptom, t0.Add(40*time.Second)),
	}
	edges := []model.Edge{
		edge("backend", "redis", model.EdgeFromComposeDependsOn),
		edge("nginx", "backend", model.EdgeFromComposeDependsOn),
	}
	got := Correlate(fs, edges)

	aof := byRule(got, "redis.aof-corruption", "redis")
	if !aof.RootCause || len(aof.CausedBy) != 0 {
		t.Fatalf("AOF corruption must be the root cause: %+v", aof)
	}
	loop := byRule(got, "docker.restart-loop", "redis")
	if loop.RootCause || !slices.Contains(loop.CausedBy, aof.ID) {
		t.Errorf("restart loop must be explained by AOF on the same service: %+v", loop)
	}
	refused := byRule(got, "app.connection-refused", "backend")
	if !slices.Contains(refused.CausedBy, aof.ID) || slices.Contains(refused.CausedBy, loop.ID) {
		t.Errorf("backend must link to redis' top-level finding only: %+v", refused.CausedBy)
	}
	if len(refused.LinkReasons) == 0 || !strings.Contains(refused.LinkReasons[0], "backend depends on redis (compose_depends_on, high") ||
		!strings.Contains(refused.LinkReasons[0], "redis showed problems 4s earlier") {
		t.Errorf("link reason = %q", refused.LinkReasons)
	}
	unhealthy := byRule(got, "docker.unhealthy", "backend")
	if unhealthy.RootCause {
		t.Error("backend unhealthy is explained by redis, not a root cause")
	}
	nginx := byRule(got, "nginx.upstream-unavailable", "nginx")
	if !slices.Contains(nginx.CausedBy, unhealthy.ID) {
		t.Errorf("nginx must link to backend's findings: %+v", nginx.CausedBy)
	}

	roots := RankRootCauses(got)
	if len(roots) != 1 || roots[0].ID != aof.ID {
		t.Fatalf("roots = %+v", roots)
	}
	var chain []string
	for _, s := range ImpactChain(roots[0], got) {
		chain = append(chain, name(s))
	}
	if strings.Join(chain, " → ") != "redis → backend → nginx" {
		t.Errorf("impact chain = %v", chain)
	}
}

func TestCorrelateRejectsLaterDependencyFailure(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-10*time.Minute)),
		finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now.Add(-1*time.Minute)),
	}
	got := Correlate(fs, []model.Edge{edge("backend", "redis", model.EdgeFromLabel)})
	if b := byRule(got, "app.connection-refused", "backend"); len(b.CausedBy) != 0 || b.RootCause {
		t.Errorf("redis broke 9 min after backend: no link; backend stays an unexplained symptom: %+v", b)
	}
	if r := byRule(got, "docker.unhealthy", "redis"); !r.RootCause {
		t.Error("redis unhealthy (role either, unexplained) is a root-cause candidate")
	}
}

func TestCorrelateIgnoresWeakEdgesAndWarnings(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now),
		finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now),
		finding("app.slow", "cache", model.SeverityWarning, model.RoleEither, now),
	}
	got := Correlate(fs, []model.Edge{
		edge("backend", "redis", model.EdgeFromNetwork), // low confidence
		edge("backend", "cache", model.EdgeFromLabel),   // dependency only has a warning
	})
	if b := byRule(got, "app.connection-refused", "backend"); len(b.CausedBy) != 0 {
		t.Errorf("weak edges and warning-level dependencies must not explain errors: %+v", b.CausedBy)
	}
}

func TestCorrelateIsIdempotentAndCycleSafe(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{
		finding("docker.unhealthy", "a", model.SeverityError, model.RoleEither, now),
		finding("docker.unhealthy", "b", model.SeverityError, model.RoleEither, now),
	}
	edges := []model.Edge{edge("a", "b", model.EdgeFromLabel), edge("b", "a", model.EdgeFromLabel)}
	once := Correlate(fs, edges)
	twice := Correlate(once, edges)
	for i := range once {
		if strings.Join(once[i].CausedBy, ",") != strings.Join(twice[i].CausedBy, ",") || once[i].RootCause != twice[i].RootCause {
			t.Errorf("not idempotent: %+v vs %+v", once[i], twice[i])
		}
	}
	for _, f := range once {
		_ = ImpactChain(f, once) // must terminate on cycles
	}
}

// A restart loop seen only through container state must still explain a
// dependent's earlier connection errors: state evidence carries the collection
// time, not the time the loop began.
func TestCorrelateStateOnlyDependency(t *testing.T) {
	t.Parallel()
	loop := finding("docker.restart-loop", "redis", model.SeverityError, model.RoleSymptom, now)
	loop.Role = model.RoleEither
	loop.Evidence[0].Source = "state"
	fs := []model.Finding{
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-10*time.Minute)),
		loop,
	}
	got := Correlate(fs, []model.Edge{edge("backend", "redis", model.EdgeFromComposeDependsOn)})
	if b := byRule(got, "app.connection-refused", "backend"); len(b.CausedBy) != 1 {
		t.Errorf("backend must link to redis' state-only finding: %+v", b)
	}
}

func linkTo(f model.Finding, cause string) (model.Link, bool) {
	for _, l := range f.Links {
		if l.Cause == cause {
			return l, true
		}
	}
	return model.Link{}, false
}

func withState(f model.Finding) model.Finding {
	f.Evidence = append(f.Evidence, model.Evidence{Service: f.Services[0], Source: "state", At: now, Text: "still failing"})
	return f
}

func TestCorrelateLinkConfidence(t *testing.T) {
	t.Parallel()
	stateOnly := func(f model.Finding) model.Finding {
		f.Evidence = []model.Evidence{{Service: f.Services[0], Source: "state", At: now}}
		return f
	}
	mediumCause := withState(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now.Add(-time.Minute)))
	mediumCause.Confidence = model.ConfidenceMedium
	tests := []struct {
		name       string
		effect     model.Finding
		cause      model.Finding
		edge       model.Edge
		want       model.Confidence
		wantLag    *int
		wantReason string
	}{
		{
			name:   "high edge, close timing",
			effect: finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-50*time.Second)),
			cause:  withState(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now.Add(-time.Minute))),
			edge:   edge("backend", "redis", model.EdgeFromComposeDependsOn),
			want:   model.ConfidenceHigh, wantLag: new(10), wantReason: "redis showed problems 10s earlier",
		},
		{
			name:   "medium edge",
			effect: finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now),
			cause:  withState(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now)),
			edge:   edge("backend", "redis", model.EdgeFromEnvVar),
			want:   model.ConfidenceMedium, wantLag: new(0), wantReason: "link confidence medium: the dependency edge is medium confidence",
		},
		{
			name:   "no timestamps",
			effect: finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now),
			cause:  stateOnly(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now)),
			edge:   edge("backend", "redis", model.EdgeFromLabel),
			want:   model.ConfidenceMedium, wantReason: "no log or event timestamps confirm the order",
		},
		{
			name:   "problems far apart but the cause is still failing",
			effect: finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-2*time.Minute)),
			cause:  withState(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now.Add(-40*time.Minute))),
			edge:   edge("backend", "redis", model.EdgeFromLabel),
			want:   model.ConfidenceMedium, wantLag: new(38 * 60), wantReason: "the problems began 38m apart",
		},
		{
			name:   "medium cause finding",
			effect: finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-50*time.Second)),
			cause:  mediumCause,
			edge:   edge("backend", "redis", model.EdgeFromLabel),
			want:   model.ConfidenceMedium, wantLag: new(10), wantReason: "the cause finding has medium confidence",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Correlate([]model.Finding{tt.effect, tt.cause}, []model.Edge{tt.edge})
			l, ok := linkTo(got[0], tt.cause.ID)
			if !ok {
				t.Fatalf("no link: %+v", got[0])
			}
			if l.Kind != model.LinkDependency || l.Confidence != tt.want || l.Edge == nil || l.Edge.Source != tt.edge.Source {
				t.Errorf("link = %+v, want dependency/%s via %s", l, tt.want, tt.edge.Source)
			}
			if (l.LagSeconds == nil) != (tt.wantLag == nil) || (l.LagSeconds != nil && *l.LagSeconds != *tt.wantLag) {
				t.Errorf("lag = %v, want %v", l.LagSeconds, tt.wantLag)
			}
			if !strings.Contains(l.Reason, tt.wantReason) || got[0].LinkReasons[0] != l.Reason {
				t.Errorf("reason = %q, want it to contain %q (and link_reasons to match)", l.Reason, tt.wantReason)
			}
		})
	}
}

// A dependency seen only in old log lines had recovered before the dependent
// started failing: not its cause.
func TestCorrelateRecoveredDependency(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-2*time.Minute)),
		finding("redis.aof-corruption", "redis", model.SeverityCritical, model.RoleCause, now.Add(-40*time.Minute)),
	}
	got := Correlate(fs, []model.Edge{edge("backend", "redis", model.EdgeFromLabel)})
	if b := byRule(got, "app.connection-refused", "backend"); len(b.CausedBy) != 0 {
		t.Errorf("redis had stopped failing 38m before backend: no link: %+v", b.Links)
	}
}

// Several edges between the same services produce one link, via the strongest edge.
func TestCorrelateStrongestEdge(t *testing.T) {
	t.Parallel()
	fs := []model.Finding{
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now),
		withState(finding("docker.unhealthy", "redis", model.SeverityError, model.RoleEither, now)),
	}
	got := Correlate(fs, []model.Edge{
		edge("backend", "redis", model.EdgeFromEnvVar),
		edge("backend", "redis", model.EdgeFromComposeDependsOn),
	})
	b := byRule(got, "app.connection-refused", "backend")
	if len(b.Links) != 1 || b.Links[0].Edge.Source != model.EdgeFromComposeDependsOn || b.Links[0].Confidence != model.ConfidenceHigh {
		t.Errorf("links = %+v", b.Links)
	}
}

func hostFindingAt(rule, target string, at time.Time, source string) model.Finding {
	id := model.MustServiceID(target, model.KindHost, "srv1")
	return model.Finding{
		ID: model.FindingID(rule, []model.ServiceID{id}), RuleID: rule, Title: rule,
		Severity: model.SeverityCritical, Confidence: model.ConfidenceHigh, Role: model.RoleCause, Services: []model.ServiceID{id},
		Evidence: []model.Evidence{{Service: id, Source: source, At: at}},
	}
}

func TestCorrelateHostLinks(t *testing.T) {
	t.Parallel()
	t0 := now.Add(-5 * time.Minute)
	tests := []struct {
		name     string
		host     model.Finding
		effectAt time.Time
		want     model.Confidence // "" = no link
	}{
		{"same moment", hostFindingAt("linux.kernel-oom-kill", "t", t0, "logs"), t0.Add(3 * time.Second), model.ConfidenceHigh},
		{"minutes later", hostFindingAt("linux.kernel-oom-kill", "t", t0, "logs"), t0.Add(4 * time.Minute), model.ConfidenceMedium},
		{"too late", hostFindingAt("linux.kernel-oom-kill", "t", t0, "logs"), t0.Add(11 * time.Minute), ""},
		{"before the host problem", hostFindingAt("linux.kernel-oom-kill", "t", t0, "logs"), t0.Add(-5 * time.Minute), ""},
		{"no timestamp", hostFindingAt("linux.disk-full", "t", t0, "metrics"), t0.Add(3 * time.Second), ""},
		{"other target", hostFindingAt("linux.kernel-oom-kill", "other", t0, "logs"), t0.Add(3 * time.Second), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			eff := finding("docker.exit-nonzero", "backend", model.SeverityError, model.RoleEither, tt.effectAt)
			got := Correlate([]model.Finding{eff, tt.host}, nil)
			l, ok := linkTo(got[0], tt.host.ID)
			if tt.want == "" {
				if ok || !got[0].RootCause {
					t.Errorf("want no link and backend a root cause: %+v", got[0])
				}
				return
			}
			if !ok || l.Kind != model.LinkHost || l.Confidence != tt.want || got[0].RootCause {
				t.Fatalf("link = %+v (ok %t), want host/%s", l, ok, tt.want)
			}
			if !strings.Contains(l.Reason, "backend runs on host srv1, which showed problems") {
				t.Errorf("reason = %q", l.Reason)
			}
			if !got[1].RootCause || !slices.Contains(got[1].Impacts, eff.ID) {
				t.Errorf("host finding must be the root with backend in its impact: %+v", got[1])
			}
		})
	}
}

func TestImpactReachAndRanking(t *testing.T) {
	t.Parallel()
	// Two critical root causes of equal confidence, each reaching one other
	// service: the one reached through a high-confidence link ranks first.
	fs := []model.Finding{
		finding("redis.aof-corruption", "redis", model.SeverityCritical, model.RoleCause, now.Add(-time.Minute)),
		finding("app.connection-refused", "backend", model.SeverityError, model.RoleSymptom, now.Add(-50*time.Second)),
		finding("postgres.startup-failure", "db", model.SeverityCritical, model.RoleCause, now.Add(-time.Minute)),
		finding("app.connection-refused", "api", model.SeverityError, model.RoleSymptom, now.Add(-50*time.Second)),
	}
	got := Correlate(fs, []model.Edge{
		edge("backend", "redis", model.EdgeFromLabel),
		edge("api", "db", model.EdgeFromEnvVar),
	})
	roots := RankRootCauses(got)
	if len(roots) != 2 || roots[0].RuleID != "redis.aof-corruption" {
		t.Fatalf("roots = %v", roots)
	}
	reach := ImpactReach(roots[1], got)
	if len(reach) != 2 || name(reach[1].Service) != "api" || reach[1].Confidence != model.ConfidenceMedium || reach[0].Confidence != model.ConfidenceHigh {
		t.Errorf("reach = %+v", reach)
	}
}
