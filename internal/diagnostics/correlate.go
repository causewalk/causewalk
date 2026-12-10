package diagnostics

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Time windows used by correlation (ARCHITECTURE.md §7.2).
const (
	// linkTolerance allows a cause's first evidence to appear slightly after the
	// effect's (clock skew, log buffering) and still be considered its cause.
	linkTolerance = 60 * time.Second
	// closeWindow: an effect that began within this long after its cause is
	// supported by the timing; a longer gap caps the link at medium.
	closeWindow = 10 * time.Minute
	// hostWindow: a host-level problem explains a finding on that host only if
	// the finding began within this long after it. Time is the only evidence
	// for host links, so they need it.
	hostWindow = 10 * time.Minute
	// recoveryGap: a cause seen only in logs/events whose last evidence is this
	// much older than the effect's first had recovered before the effect began.
	recoveryGap = 10 * time.Minute
)

// Correlate links findings into cause → effect relations and marks root causes
// (ARCHITECTURE.md §7.2). It annotates findings and never removes any.
//
//   - Same service: a non-cause finding is caused by role=cause findings on the
//     same service (Redis restart loop ← Redis AOF corruption).
//   - Dependency: a non-cause finding on A is caused by the top-level failing
//     findings (severity ≥ error) of B when A depends on B through an edge of
//     confidence ≥ medium.
//   - Host: a non-cause finding on a target that nothing else explains is
//     caused by a top-level host finding (severity ≥ error) of that target that
//     began at most 10 minutes before it (both need log/event timestamps).
//   - Every link must fit the time window: the cause did not start clearly after
//     the effect and had not recovered before the effect began. Its confidence is
//     the weakest of the cause's confidence, the edge's and the timing's.
//   - Root cause: a finding that nothing explains and that is not a pure symptom.
//     A symptom with no identified cause stays RootCause=false: its cause is
//     somewhere StackDoctor cannot see.
func Correlate(findings []model.Finding, edges []model.Edge) []model.Finding {
	fs := make([]model.Finding, len(findings))
	copy(fs, findings)
	spans := make([]span, len(fs))
	for i := range fs {
		fs[i].CausedBy, fs[i].Impacts, fs[i].LinkReasons, fs[i].Links, fs[i].RootCause = nil, nil, nil, nil, false
		spans[i] = spanOf(fs[i])
	}

	byService := map[model.ServiceID][]int{}
	for i, f := range fs {
		for _, s := range f.Services {
			byService[s] = append(byService[s], i)
		}
	}
	add := func(effect, cause int, l model.Link) {
		if effect == cause || slices.Contains(fs[effect].CausedBy, fs[cause].ID) {
			return
		}
		l.Cause = fs[cause].ID
		fs[effect].CausedBy = append(fs[effect].CausedBy, fs[cause].ID)
		fs[effect].Links = append(fs[effect].Links, l)
		fs[cause].Impacts = append(fs[cause].Impacts, fs[effect].ID)
	}

	// 1. Same-service links.
	for _, svc := range sortedServices(byService) {
		idxs := byService[svc]
		for _, e := range idxs {
			if fs[e].Role == model.RoleCause {
				continue
			}
			for _, c := range idxs {
				if fs[c].Role != model.RoleCause || e == c {
					continue
				}
				tm, ok := timing(spans[c], spans[e])
				if !ok {
					continue
				}
				r := fmt.Sprintf("same service %s: %s", name(svc), fs[c].Title)
				if tm.lag != nil && *tm.lag >= 1 {
					r += fmt.Sprintf(" began %s earlier and", human(time.Duration(*tm.lag)*time.Second))
				}
				add(e, c, model.Link{
					Kind: model.LinkSameService, Confidence: fs[c].Confidence, LagSeconds: tm.lag,
					Reason: r + " likely explains " + fs[e].Title,
				})
			}
		}
	}

	// 2. Dependency links to top-level findings, decided on
	// the same-service state and applied after, so the order of edges and
	// findings does not change the result.
	topLevel := func(i int) bool { return len(fs[i].CausedBy) == 0 }
	effect := func(i int) bool {
		return fs[i].Role != model.RoleCause && fs[i].Severity.AtLeast(model.SeverityWarning)
	}
	cause := func(i int) bool { return fs[i].Severity.AtLeast(model.SeverityError) && topLevel(i) }
	type pending struct {
		effect, cause int
		link          model.Link
	}
	var cross []pending

	for _, e := range strongestEdges(edges) {
		if e.Confidence.Rank() < model.ConfidenceMedium.Rank() {
			continue // e.g. shared network: too weak to blame anything
		}
		for _, a := range byService[e.From] {
			if !effect(a) {
				continue
			}
			for _, b := range byService[e.To] {
				if !cause(b) {
					continue
				}
				tm, ok := timing(spans[b], spans[a])
				if !ok {
					continue
				}
				conf, limit := weakest(
					factor{fs[b].Confidence, "the cause finding has " + string(fs[b].Confidence) + " confidence"},
					factor{e.Confidence, "the dependency edge is " + string(e.Confidence) + " confidence"},
					tm.factor,
				)
				edge := e
				cross = append(cross, pending{a, b, model.Link{
					Kind: model.LinkDependency, Confidence: conf, Edge: &edge, LagSeconds: tm.lag,
					Reason: dependencyReason(e, fs[b], tm, conf, limit),
				}})
			}
		}
	}

	for _, p := range cross {
		add(p.effect, p.cause, p.link)
	}

	// 3. Host links, only for findings nothing else explains: time is their only
	// evidence, so a same-service cause or a failing dependency is the better
	// explanation (and the dependency is itself linked to the host).
	cross = cross[:0]
	hostsByTarget := map[string][]int{}
	for i, f := range fs {
		if t, k, ok := hostFinding(f); ok && k == model.KindHost {
			hostsByTarget[t] = append(hostsByTarget[t], i)
		}
	}
	for a, f := range fs {
		t, k, ok := hostFinding(f)
		if !ok || k == model.KindHost || !effect(a) || len(f.CausedBy) > 0 {
			continue
		}
		for _, h := range hostsByTarget[t] {
			if !cause(h) || fs[h].Role == model.RoleSymptom {
				continue
			}
			sa, sh := spans[a], spans[h]
			if sa.first.IsZero() || sh.first.IsZero() {
				continue // time is the only evidence for a host link
			}
			tm, ok := timing(sh, sa)
			if !ok || *tm.lag > int(hostWindow/time.Second) {
				continue
			}
			tf := factor{model.ConfidenceHigh, ""}
			if *tm.lag > int(linkTolerance/time.Second) {
				tf = factor{model.ConfidenceMedium, "only the timing connects them (" + human(time.Duration(*tm.lag)*time.Second) + " apart)"}
			}
			conf, limit := weakest(factor{fs[h].Confidence, "the cause finding has " + string(fs[h].Confidence) + " confidence"}, tf)
			cross = append(cross, pending{a, h, model.Link{
				Kind: model.LinkHost, Confidence: conf, LagSeconds: tm.lag,
				Reason: hostReason(f, fs[h], tm, conf, limit),
			}})
		}
	}
	for _, p := range cross {
		add(p.effect, p.cause, p.link)
	}

	for i := range fs {
		f := &fs[i]
		sort.SliceStable(f.Links, func(x, y int) bool {
			a, b := f.Links[x], f.Links[y]
			if a.Confidence.Rank() != b.Confidence.Rank() {
				return a.Confidence.Rank() > b.Confidence.Rank()
			}
			if a.Kind != b.Kind {
				return slices.Index(model.LinkKinds, a.Kind) < slices.Index(model.LinkKinds, b.Kind)
			}
			return a.Cause < b.Cause
		})
		for _, l := range f.Links {
			f.LinkReasons = append(f.LinkReasons, l.Reason)
		}
		sort.Strings(f.CausedBy)
		sort.Strings(f.Impacts)
		f.RootCause = len(f.CausedBy) == 0 && f.Role != model.RoleSymptom
	}
	return fs
}

// span is when a finding's problem was seen. Only log lines and events carry the
// time something happened; other evidence (state, metrics, graph) is stamped
// with the collection time and says nothing about order, but it does say the
// problem is still there (current).
type span struct {
	first, last time.Time
	current     bool
}

func spanOf(f model.Finding) span {
	var s span
	for _, e := range f.Evidence {
		if e.Source != "logs" && e.Source != "events" {
			s.current = true
			continue
		}
		if e.At.IsZero() {
			continue
		}
		if s.first.IsZero() || e.At.Before(s.first) {
			s.first = e.At
		}
		if e.At.After(s.last) {
			s.last = e.At
		}
	}
	return s
}

// factor is one thing that bounds a link's confidence, with the reason shown
// when it is the limiting one.
type factor struct {
	conf   model.Confidence
	reason string
}

func weakest(fs ...factor) (model.Confidence, string) {
	best := fs[0]
	for _, f := range fs[1:] {
		if f.conf.Rank() < best.conf.Rank() {
			best = f
		}
	}
	return best.conf, best.reason
}

type linkTiming struct {
	lag    *int   // effect's first evidence − cause's first, in seconds; nil if unknown
	factor factor // what the timing supports
}

// timing checks that cause c can explain effect e in time. It rejects a cause
// that began clearly after the effect, and a cause seen only in logs/events that
// had stopped well before the effect began (it had recovered).
func timing(c, e span) (linkTiming, bool) {
	if c.first.IsZero() || e.first.IsZero() {
		return linkTiming{factor: factor{model.ConfidenceMedium, "no log or event timestamps confirm the order"}}, true
	}
	if c.first.After(e.first.Add(linkTolerance)) {
		return linkTiming{}, false // the cause broke after the effect
	}
	if !c.current && e.first.Sub(c.last) > recoveryGap {
		return linkTiming{}, false // the cause had stopped long before the effect began
	}
	d := e.first.Sub(c.first)
	lag := int(d.Round(time.Second) / time.Second)
	if d > closeWindow {
		return linkTiming{lag: &lag, factor: factor{model.ConfidenceMedium, "the problems began " + human(d) + " apart"}}, true
	}
	return linkTiming{lag: &lag, factor: factor{model.ConfidenceHigh, ""}}, true
}

func lagNote(who string, lag *int) string {
	if lag == nil {
		return ""
	}
	switch d := time.Duration(*lag) * time.Second; {
	case d >= time.Second:
		return fmt.Sprintf("%s showed problems %s earlier", who, human(d))
	case d <= -time.Second:
		return fmt.Sprintf("%s showed problems %s later (within tolerance)", who, human(-d))
	default:
		return fmt.Sprintf("%s showed problems at the same time", who)
	}
}

func dependencyReason(e model.Edge, cause model.Finding, tm linkTiming, conf model.Confidence, limit string) string {
	r := fmt.Sprintf("%s depends on %s (%s, %s confidence", name(e.From), name(e.To), e.Source, e.Confidence)
	if e.Evidence != "" {
		r += ": " + e.Evidence
	}
	r += ")"
	if n := lagNote(name(e.To), tm.lag); n != "" {
		r += ", and " + n
	}
	return r + "; " + cause.Title + " likely explains it" + limitNote(conf, limit)
}

func hostReason(effect, cause model.Finding, tm linkTiming, conf model.Confidence, limit string) string {
	r := fmt.Sprintf("%s runs on host %s", name(effect.Services[0]), name(cause.Services[0]))
	if n := lagNote("the host", tm.lag); n != "" {
		r += ", which " + strings.TrimPrefix(n, "the host ")
	}
	return r + "; " + cause.Title + " likely explains it" + limitNote(conf, limit)
}

func limitNote(conf model.Confidence, limit string) string {
	if conf == model.ConfidenceHigh || limit == "" {
		return ""
	}
	return fmt.Sprintf(" (link confidence %s: %s)", conf, limit)
}

// hostFinding returns the target and kind of a finding's first service.
func hostFinding(f model.Finding) (string, model.ServiceKind, bool) {
	if len(f.Services) == 0 {
		return "", "", false
	}
	t, k, _, err := f.Services[0].Parts()
	return t, k, err == nil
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

// strongestEdges keeps one edge per (from, to): the most confident, then the
// first by source name, sorted by from and to.
func strongestEdges(es []model.Edge) []model.Edge {
	best := map[[2]model.ServiceID]model.Edge{}
	for _, e := range es {
		k := [2]model.ServiceID{e.From, e.To}
		cur, ok := best[k]
		if !ok || e.Confidence.Rank() > cur.Confidence.Rank() ||
			(e.Confidence == cur.Confidence && e.Source < cur.Source) {
			best[k] = e
		}
	}
	out := make([]model.Edge, 0, len(best))
	for _, e := range best {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

func sortedServices(m map[model.ServiceID][]int) []model.ServiceID {
	out := make([]model.ServiceID, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func name(id model.ServiceID) string {
	if _, _, n, err := id.Parts(); err == nil {
		return n
	}
	return string(id)
}

// Reach is a service affected by a root cause, with the confidence of the
// strongest chain of links that reaches it (the weakest link along that chain).
type Reach struct {
	Service    model.ServiceID
	Confidence model.Confidence
}

// ImpactReach returns the services affected by a root-cause finding in
// breadth-first order, starting with the root's own services (confidence high),
// each with its chain confidence.
func ImpactReach(root model.Finding, all []model.Finding) []Reach {
	byID := map[string]model.Finding{}
	for _, f := range all {
		byID[f.ID] = f
	}
	// Widest path: chain confidence of each reachable finding, relaxed until stable.
	conf := map[string]int{root.ID: model.ConfidenceHigh.Rank()}
	for changed := true; changed; {
		changed = false
		for id, c := range conf {
			for _, next := range byID[id].Impacts {
				n, ok := byID[next]
				if !ok {
					continue
				}
				for _, l := range n.Links {
					if l.Cause == id {
						if v := min(c, l.Confidence.Rank()); v > conf[next] || !has(conf, next) {
							conf[next] = v
							changed = true
						}
					}
				}
			}
		}
	}

	var out []Reach
	idx := map[model.ServiceID]int{}
	seenF := map[string]bool{root.ID: true}
	queue := []model.Finding{root}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		for _, s := range f.Services {
			c := model.Confidences[max(conf[f.ID], 0)]
			if i, ok := idx[s]; !ok {
				idx[s] = len(out)
				out = append(out, Reach{s, c})
			} else if c.Rank() > out[i].Confidence.Rank() {
				out[i].Confidence = c
			}
		}
		for _, id := range f.Impacts {
			if next, ok := byID[id]; ok && !seenF[id] {
				seenF[id] = true
				queue = append(queue, next)
			}
		}
	}
	return out
}

func has(m map[string]int, k string) bool { _, ok := m[k]; return ok }

// ImpactChain returns the services affected by a root-cause finding, in
// breadth-first order starting with the root's own services.
func ImpactChain(root model.Finding, all []model.Finding) []model.ServiceID {
	reach := ImpactReach(root, all)
	out := make([]model.ServiceID, len(reach))
	for i, r := range reach {
		out[i] = r.Service
	}
	return out
}

// RankRootCauses orders root-cause findings: severity, confidence, then impact,
// where each affected service counts by the confidence of the chain reaching it.
func RankRootCauses(all []model.Finding) []model.Finding {
	var roots []model.Finding
	for _, f := range all {
		if f.RootCause {
			roots = append(roots, f)
		}
	}
	impact := map[string]int{}
	for _, r := range roots {
		for _, x := range ImpactReach(r, all) {
			impact[r.ID] += x.Confidence.Rank() + 1
		}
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
