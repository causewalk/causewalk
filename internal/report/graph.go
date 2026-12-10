package report

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Link is every edge between one ordered pair of services, collapsed for
// display: the highest confidence wins and all sources are listed.
type Link struct {
	From, To   model.ServiceID
	Confidence model.Confidence
	Sources    []model.EdgeSource
	Evidence   []string
}

// Links collapses edges by (from, to), sorted by from and to.
func Links(edges []model.Edge) []Link {
	idx := map[string]int{}
	var out []Link
	for _, e := range edges {
		k := string(e.From) + "|" + string(e.To)
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, Link{From: e.From, To: e.To, Confidence: e.Confidence})
		}
		l := &out[i]
		if e.Confidence.Rank() > l.Confidence.Rank() {
			l.Confidence = e.Confidence
		}
		if !slices.Contains(l.Sources, e.Source) {
			l.Sources = append(l.Sources, e.Source)
		}
		if e.Evidence != "" {
			l.Evidence = append(l.Evidence, e.Evidence)
		}
	}
	for i := range out {
		sort.Slice(out[i].Sources, func(a, b int) bool {
			return slices.Index(model.EdgeSources, out[i].Sources[a]) < slices.Index(model.EdgeSources, out[i].Sources[b])
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

func sourcesText(ss []model.EdgeSource) string {
	parts := make([]string, len(ss))
	for i, s := range ss {
		parts[i] = string(s)
	}
	return strings.Join(parts, ", ")
}

// GraphOptions controls GraphText.
type GraphOptions struct {
	Style Style
	// Evidence prints why each edge exists under it.
	Evidence bool
}

// GraphText writes the dependency graph per target: each service with what it
// depends on, the confidence of the link and where it came from.
func GraphText(w io.Writer, r model.Report, opt GraphOptions) error {
	p := &printer{w: w}
	st := opt.Style
	svcs := servicesByID(r)
	links := Links(r.Edges)
	byFrom := map[model.ServiceID][]Link{}
	linked := map[model.ServiceID]bool{}
	for _, l := range links {
		byFrom[l.From] = append(byFrom[l.From], l)
		linked[l.From], linked[l.To] = true, true
	}

	scopeLine(p, r, st)
	targetErrors(p, r, st)
	for i, target := range r.Targets {
		if i > 0 {
			p.line("")
		}
		p.line("%s", st.bold("Target: "+target))
		var froms []model.Service
		var alone []string
		for _, s := range r.Services {
			if s.Target != target || s.Kind == model.KindHost {
				continue
			}
			switch {
			case len(byFrom[s.ID]) > 0:
				froms = append(froms, s)
			case !linked[s.ID]:
				alone = append(alone, s.Name)
			}
		}
		if len(froms) == 0 {
			p.line("  No dependencies found.")
		}
		for _, s := range froms {
			p.line("")
			p.line("  %s", st.bold(nodeLabel(s)))
			rows := make([][]string, 0, len(byFrom[s.ID]))
			for _, l := range byFrom[s.ID] {
				rows = append(rows, []string{"→ " + svcName(l.To, svcs), confidenceText(st, l.Confidence), st.dim(sourcesText(l.Sources))})
			}
			lines := columns(rows, "    ")
			for j, l := range byFrom[s.ID] {
				p.line("%s", lines[j])
				if opt.Evidence {
					for _, ev := range l.Evidence {
						p.line("        %s", st.dim(ev))
					}
				}
			}
		}
		if len(alone) > 0 {
			sort.Strings(alone)
			p.line("")
			p.line("  %s %s", st.dim("No known dependencies:"), strings.Join(alone, ", "))
		}
	}
	p.line("")
	p.line("%s", st.dim("A → B means A depends on B. Confidence: high = declared (depends_on, labels, Nginx upstream),"))
	p.line("%s", st.dim("medium = inferred from env vars or an open TCP connection, low = shared network only (--weak)."))
	if line := targetSummary(r, st); line != "" {
		p.line("%s", line)
	}
	notChecked(p, r, st)
	return p.err
}

func confidenceText(st Style, c model.Confidence) string {
	switch c {
	case model.ConfidenceHigh:
		return st.green(string(c))
	case model.ConfidenceMedium:
		return st.yellow(string(c))
	default:
		return st.dim(string(c))
	}
}

func nodeLabel(s model.Service) string {
	label := s.Name
	if t := typeText(s); t != "-" {
		label += " (" + t + ")"
	}
	return label
}

// graphNodes returns the services that take part in a link, grouped by target.
func graphNodes(r model.Report, links []Link) (map[string][]model.Service, []string) {
	in := map[model.ServiceID]bool{}
	for _, l := range links {
		in[l.From], in[l.To] = true, true
	}
	byTarget := map[string][]model.Service{}
	for _, s := range r.Services {
		if in[s.ID] {
			byTarget[s.Target] = append(byTarget[s.Target], s)
		}
	}
	var targets []string
	for _, t := range r.Targets {
		if len(byTarget[t]) > 0 {
			targets = append(targets, t)
		}
	}
	return byTarget, targets
}

// GraphDOT writes the graph in Graphviz DOT. Services without dependencies
// are left out. Line style encodes confidence: solid high, dashed medium,
// dotted low.
func GraphDOT(w io.Writer, r model.Report) error {
	p := &printer{w: w}
	links := Links(r.Edges)
	byTarget, targets := graphNodes(r, links)
	p.line("digraph stackdoctor {")
	p.line("  rankdir=LR;")
	p.line(`  node [shape=box, style=rounded, fontname="Helvetica"];`)
	p.line(`  edge [fontname="Helvetica", fontsize=10];`)
	for i, t := range targets {
		p.line("  subgraph %s {", dotID(fmt.Sprintf("cluster_%d", i)))
		p.line("    label=%s;", dotID(t))
		for _, s := range byTarget[t] {
			label := s.Name
			if tt := typeText(s); tt != "-" {
				label += "\n" + tt
			}
			p.line("    %s [label=%s];", dotID(string(s.ID)), dotID(label))
		}
		p.line("  }")
	}
	for _, l := range links {
		style := map[model.Confidence]string{model.ConfidenceHigh: "solid", model.ConfidenceMedium: "dashed"}[l.Confidence]
		if style == "" {
			style = "dotted"
		}
		p.line("  %s -> %s [label=%s, style=%s];", dotID(string(l.From)), dotID(string(l.To)),
			dotID(sourcesText(l.Sources)+" ("+string(l.Confidence)+")"), style)
	}
	p.line("}")
	return p.err
}

func dotID(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

// GraphMermaid writes the graph as a Mermaid flowchart, e.g. for Markdown
// files and issues. High-confidence links are solid, others dotted.
func GraphMermaid(w io.Writer, r model.Report) error {
	p := &printer{w: w}
	links := Links(r.Edges)
	byTarget, targets := graphNodes(r, links)
	ids := map[model.ServiceID]string{}
	p.line("flowchart LR")
	n := 0
	for _, t := range targets {
		p.line("  subgraph t%d[%s]", n, mermaidText(t))
		n++
		for _, s := range byTarget[t] {
			id := fmt.Sprintf("n%d", len(ids))
			ids[s.ID] = id
			label := mermaidText(s.Name)
			if tt := typeText(s); tt != "-" {
				label = mermaidText(s.Name + "<br/>" + tt)
			}
			p.line("    %s[%s]", id, label)
		}
		p.line("  end")
	}
	for _, l := range links {
		arrow := "-.->"
		if l.Confidence == model.ConfidenceHigh {
			arrow = "-->"
		}
		p.line("  %s %s|%s| %s", ids[l.From], arrow, mermaidText(sourcesText(l.Sources)+" ("+string(l.Confidence)+")"), ids[l.To])
	}
	return p.err
}

// mermaidText quotes a label; quotes inside become an entity.
func mermaidText(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, "#quot;") + `"`
}
