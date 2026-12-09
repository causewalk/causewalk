package diagnostics

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// linkTolerance allows a dependency's first evidence to appear slightly after the
// dependent's (clock skew, log buffering) and still be considered its cause.
const linkTolerance = 60 * time.Second

// Correlate links findings into cause → effect relations and marks root causes
// (ARCHITECTURE.md §7.2). It annotates findings and never removes any.
//
//   - Same service: a non-cause finding is caused by role=cause findings on the
//     same service (Redis restart loop ← Redis AOF corruption).
//   - Across services: a non-cause finding on A is caused by the top-level failing
//     findings (severity ≥ error) of B when A depends on B through an edge of
//     confidence ≥ medium and B did not start failing clearly after A.
//   - Root cause: a finding that nothing explains and that is not a pure symptom.
//     A symptom with no identified cause stays RootCause=false: its cause is
//     somewhere StackDoctor cannot see.
func Correlate(findings []model.Finding, edges []model.Edge) []model.Finding {
	fs := make([]model.Finding, len(findings))
	copy(fs, findings)
	for i := range fs {
		fs[i].CausedBy, fs[i].Impacts, fs[i].LinkReasons, fs[i].RootCause = nil, nil, nil, false
	}

	byService := map[model.ServiceID][]int{}
	for i, f := range fs {
		for _, s := range f.Services {
			byService[s] = append(byService[s], i)
		}
	}
	link := func(effect, cause int, reason string) {
		if effect == cause || slices.Contains(fs[effect].CausedBy, fs[cause].ID) {
			return
		}
		fs[effect].CausedBy = append(fs[effect].CausedBy, fs[cause].ID)
		fs[effect].LinkReasons = append(fs[effect].LinkReasons, reason)
		fs[cause].Impacts = append(fs[cause].Impacts, fs[effect].ID)
	}

	// 1. Same-service links.
	for svc, idxs := range byService {
		for _, e := range idxs {
			if fs[e].Role == model.RoleCause {
				continue
			}
			for _, c := range idxs {
				if fs[c].Role == model.RoleCause {
					link(e, c, fmt.Sprintf("same service %s: %s explains %s", name(svc), fs[c].Title, fs[e].Title))
				}
			}
		}
	}

	// 2. Cross-service links along dependency edges, to the dependency's top-level findings.
	topLevel := func(i int) bool { return len(fs[i].CausedBy) == 0 }
	var cross [][2]int // decided on the same-service state, applied after
	var reasons []string
	for _, e := range sortedEdges(edges) {
		if e.Confidence.Rank() < model.ConfidenceMedium.Rank() {
			continue // e.g. shared network: too weak to blame anything
		}
		for _, a := range byService[e.From] {
			if fs[a].Role == model.RoleCause || !fs[a].Severity.AtLeast(model.SeverityWarning) {
				continue
			}
			for _, b := range byService[e.To] {
				if !fs[b].Severity.AtLeast(model.SeverityError) || !topLevel(b) {
					continue
				}
				ta, tb := firstEvidence(fs[a]), firstEvidence(fs[b])
				if !ta.IsZero() && !tb.IsZero() && tb.After(ta.Add(linkTolerance)) {
					continue // the dependency broke after the dependent: not its cause
				}
				cross = append(cross, [2]int{a, b})
				reasons = append(reasons, crossReason(e, fs[b], ta, tb))
			}
		}
	}
	for i, p := range cross {
		link(p[0], p[1], reasons[i])
	}

	for i := range fs {
		sort.Strings(fs[i].CausedBy)
		sort.Strings(fs[i].Impacts)
		fs[i].RootCause = len(fs[i].CausedBy) == 0 && fs[i].Role != model.RoleSymptom
	}
	return fs
}

func crossReason(e model.Edge, cause model.Finding, ta, tb time.Time) string {
	r := fmt.Sprintf("%s depends on %s (%s, %s confidence", name(e.From), name(e.To), e.Source, e.Confidence)
	if e.Evidence != "" {
		r += ": " + e.Evidence
	}
	r += ")"
	if !ta.IsZero() && !tb.IsZero() {
		switch d := ta.Sub(tb); {
		case d >= time.Second:
			r += fmt.Sprintf(", and %s showed problems %s earlier", name(e.To), human(d))
		case d <= -time.Second:
			r += fmt.Sprintf(", %s showed problems %s later (within tolerance)", name(e.To), human(-d))
		}
	}
	return r + "; " + cause.Title + " explains it"
}

// human formats a duration as "4s", "1m", "1m30s", "2h5m".
func human(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func sortedEdges(es []model.Edge) []model.Edge {
	out := slices.Clone(es)
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// firstEvidence is the earliest time a finding's problem was seen (zero if
// unknown). Only log lines and events carry the time something happened; other
// evidence (state, graph) is stamped with the collection time and says nothing
// about order.
func firstEvidence(f model.Finding) time.Time {
	var t time.Time
	for _, e := range f.Evidence {
		if e.Source != "logs" && e.Source != "events" {
			continue
		}
		if !e.At.IsZero() && (t.IsZero() || e.At.Before(t)) {
			t = e.At
		}
	}
	return t
}

func name(id model.ServiceID) string {
	if _, _, n, err := id.Parts(); err == nil {
		return n
	}
	return string(id)
}

// ImpactChain returns the services affected by a root-cause finding, in
// breadth-first order starting with the root's own services.
func ImpactChain(root model.Finding, all []model.Finding) []model.ServiceID {
	byID := map[string]model.Finding{}
	for _, f := range all {
		byID[f.ID] = f
	}
	var chain []model.ServiceID
	seenSvc := map[model.ServiceID]bool{}
	seenF := map[string]bool{root.ID: true}
	queue := []model.Finding{root}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		for _, s := range f.Services {
			if !seenSvc[s] {
				seenSvc[s] = true
				chain = append(chain, s)
			}
		}
		for _, id := range f.Impacts {
			if next, ok := byID[id]; ok && !seenF[id] {
				seenF[id] = true
				queue = append(queue, next)
			}
		}
	}
	return chain
}

// RankRootCauses orders root-cause findings: severity, confidence, then how many
// services they affect.
func RankRootCauses(all []model.Finding) []model.Finding {
	var roots []model.Finding
	for _, f := range all {
		if f.RootCause {
			roots = append(roots, f)
		}
	}
	impact := map[string]int{}
	for _, r := range roots {
		impact[r.ID] = len(ImpactChain(r, all))
	}
	sort.SliceStable(roots, func(i, j int) bool {
		a, b := roots[i], roots[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Confidence.Rank() != b.Confidence.Rank() {
			return a.Confidence.Rank() > b.Confidence.Rank()
		}
		if impact[a.ID] != impact[b.ID] {
			return impact[a.ID] > impact[b.ID]
		}
		return a.ID < b.ID
	})
	return roots
}
