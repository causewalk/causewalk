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
