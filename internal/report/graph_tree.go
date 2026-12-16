package report

import (
	"io"
	"sort"
	"strings"

	"github.com/causewalk/causewalk/internal/model"
)

// Tree branches.
const (
	treeMid  = "├── "
	treeLast = "└── "
	treeBar  = "│   "
	treeGap  = "    "
)

// GraphTree writes the dependency graph per target as trees: each service
// nothing depends on (an entry point such as a proxy or UI) at the top, what
// it depends on below it, recursively. A service reached again is expanded
// once and marked "↑" afterwards; a link back into the current path is a
// cycle, marked "↺". With findings in the report (the TUI), services carry
// their severity marker and the likely root cause is named, so a failure can
// be followed down the chain.
func GraphTree(w io.Writer, r model.Report, opt GraphOptions) error {
	p := &printer{w: w}
	st := opt.Style
	svcs := servicesByID(r)
	worst := worstSeverity(r.Findings)
	roots := map[model.ServiceID]bool{}
	for _, f := range r.Findings {
		if f.RootCause {
			for _, id := range f.Services {
				roots[id] = true
			}
		}
	}
	byFrom := map[model.ServiceID][]Link{}
	hasIn := map[model.ServiceID]bool{}
	for _, l := range Links(r.Edges) {
		byFrom[l.From] = append(byFrom[l.From], l)
		hasIn[l.To] = true
	}
	for id := range byFrom {
		sort.SliceStable(byFrom[id], func(i, j int) bool {
			return svcName(byFrom[id][i].To, svcs) < svcName(byFrom[id][j].To, svcs)
		})
	}

	label := func(id model.ServiceID) string {
		text := svcName(id, svcs)
		if s, ok := svcs[id]; ok {
			text = nodeLabel(s)
		}
		if sev, ok := worst[id]; ok {
			text = st.marker(sev) + " " + text
		}
		if roots[id] {
			text += " " + st.red("← likely root cause")
		}
		return text
	}

	scopeLine(p, r, st)
	targetErrors(p, r, st)
	for i, target := range r.Targets {
		if i > 0 {
			p.line("")
		}
		p.line("%s", st.bold("Target: "+target))

		var tops, alone []model.Service
		for _, s := range r.Services {
			if s.Target != target || s.Kind == model.KindHost {
				continue
			}
			switch {
			case len(byFrom[s.ID]) > 0 && !hasIn[s.ID]:
				tops = append(tops, s)
			case len(byFrom[s.ID]) == 0 && !hasIn[s.ID]:
				alone = append(alone, s)
			}
		}
		byName := func(ss []model.Service) {
			sort.SliceStable(ss, func(i, j int) bool { return ss[i].Name < ss[j].Name })
		}
		byName(tops)
		byName(alone)

		expanded := map[model.ServiceID]bool{}
		var walk func(id model.ServiceID, prefix string, path map[model.ServiceID]bool)
		walk = func(id model.ServiceID, prefix string, path map[model.ServiceID]bool) {
			expanded[id] = true
			path[id] = true
			defer delete(path, id)
			links := byFrom[id]
			for j, l := range links {
				branch, next := treeMid, treeBar
				if j == len(links)-1 {
					branch, next = treeLast, treeGap
				}
				line := label(l.To)
				switch {
				case path[l.To]:
					line = "↺ " + line + " " + st.dim("(cycle)")
				case expanded[l.To] && len(byFrom[l.To]) > 0:
					line += " " + st.dim("↑ above")
				}
				p.line("  %s%s%s  %s %s", prefix, branch, line, st.dim(sourcesText(l.Sources)), confidenceText(st, l.Confidence))
				if opt.Evidence {
					for _, ev := range l.Evidence {
						p.line("  %s%s  %s", prefix, next, st.dim(ev))
					}
				}
				if !path[l.To] && !expanded[l.To] {
					walk(l.To, prefix+next, path)
				}
			}
		}
		start := func(s model.Service) {
			p.line("")
			p.line("  %s", st.bold(label(s.ID)))
			walk(s.ID, "", map[model.ServiceID]bool{})
		}
		for _, s := range tops {
			start(s)
		}
		// Services only reachable through a cycle have no entry point: start
		// from the first one left, so nothing linked is missing.
		var rest []model.Service
		for _, s := range r.Services {
			if s.Target == target && len(byFrom[s.ID]) > 0 {
				rest = append(rest, s)
			}
		}
		byName(rest)
		for _, s := range rest {
			if !expanded[s.ID] {
				start(s)
			}
		}
		if len(tops) == 0 && len(expanded) == 0 {
			p.line("  No dependencies found.")
		}
		if len(alone) > 0 {
			names := make([]string, len(alone))
			for j, s := range alone {
				names[j] = s.Name
			}
			p.line("")
			p.line("  %s %s", st.dim("No known dependencies:"), strings.Join(names, ", "))
		}
	}
	p.line("")
	p.line("%s", st.dim("Each service is above what it depends on. ↑ above: expanded earlier · ↺: cycle."))
	p.line("%s", st.dim("Confidence: high = declared (depends_on, labels, Nginx upstream), medium = inferred from"))
	p.line("%s", st.dim("env vars or an open TCP connection, low = shared network only (--weak)."))
	if line := targetSummary(r, st); line != "" {
		p.line("%s", line)
	}
	notChecked(p, r, st)
	return p.err
}
