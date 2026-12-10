package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// DiffJSON writes a diff as indented JSON.
func DiffJSON(w io.Writer, d model.Diff) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(d)
}

func diffSide(s model.DiffSide) string {
	return fmt.Sprintf("%s (%s)", s.Name, s.CreatedAt.Local().Format("2006-01-02 15:04"))
}

// changeText renders "from → to", "+ to" or "- from" with a note.
func changeText(c model.Change, st Style) string {
	var s string
	switch {
	case c.From != "" && c.To != "":
		s = c.From + " → " + c.To
	case c.To != "":
		s = st.green("+ " + c.To)
	case c.From != "":
		s = st.red("- " + c.From)
	default:
		s = `"" → ""`
	}
	if c.Note != "" && c.Note != "added" && c.Note != "removed" {
		s += "  " + st.yellow("("+c.Note+")")
	}
	return s
}

func diffCounts(d model.Diff) string {
	var added, removed, changed int
	for _, s := range d.Services {
		switch s.Status {
		case model.DiffAdded:
			added++
		case model.DiffRemoved:
			removed++
		default:
			changed++
		}
	}
	parts := []string{plural(changed, "service") + " changed"}
	if added > 0 {
		parts = append(parts, fmt.Sprintf("%d added", added))
	}
	if removed > 0 {
		parts = append(parts, fmt.Sprintf("%d removed", removed))
	}
	if len(d.Hosts) > 0 {
		parts = append(parts, plural(len(d.Hosts), "host")+" changed")
	}
	parts = append(parts, fmt.Sprintf("%d new and %d resolved findings", len(d.FindingsNew), len(d.FindingsResolved)))
	return strings.Join(parts, ", ") + "."
}

// DiffText writes a diff for the terminal.
func DiffText(w io.Writer, d model.Diff, st Style) error {
	name, names := diffNamer(d)
	p := &printer{w: w}
	p.line("%s", st.bold("Changes from "+diffSide(d.From)+" to "+diffSide(d.To)))
	p.line("")
	empty := true
	for _, t := range d.TargetsAdded {
		p.line("%s target %s (not in %s)", st.green("+"), st.bold(t), d.From.Name)
		empty = false
	}
	for _, t := range d.TargetsRemoved {
		p.line("%s target %s (not in %s)", st.red("-"), st.bold(t), d.To.Name)
		empty = false
	}
	for _, u := range d.Unscanned {
		p.line("%s target %s not compared: could not be scanned in %s (%s)", st.fail(), st.bold(u.Target), u.Side, u.Reason)
	}
	if len(d.TargetsAdded)+len(d.TargetsRemoved)+len(d.Unscanned) > 0 {
		p.line("")
	}
	target := ""
	for _, s := range d.Services {
		empty = false
		if s.Target != target {
			if target != "" {
				p.line("")
			}
			target = s.Target
			p.line("%s", st.dim("target "+target))
		}
		switch s.Status {
		case model.DiffAdded:
			img := ""
			if len(s.Changes) > 0 {
				img = "  " + st.dim(s.Changes[0].To)
			}
			p.line("%s %s%s", st.green("+"), st.bold(s.Name), img)
		case model.DiffRemoved:
			img := ""
			if len(s.Changes) > 0 {
				img = "  " + st.dim(s.Changes[0].From)
			}
			p.line("%s %s%s", st.red("-"), st.bold(s.Name), img)
		default:
			p.line("%s %s", st.yellow("~"), st.bold(s.Name))
			rows := make([][]string, len(s.Changes))
			for i, c := range s.Changes {
				rows[i] = []string{c.Field, changeText(c, st)}
			}
			for _, l := range columns(rows, "    ") {
				p.line("%s", l)
			}
		}
	}
	for _, h := range d.Hosts {
		empty = false
		p.line("")
		p.line("%s %s", st.yellow("~"), st.bold("host "+h.Target))
		rows := make([][]string, len(h.Changes))
		for i, c := range h.Changes {
			rows[i] = []string{c.Field, changeText(c, st)}
		}
		for _, l := range columns(rows, "    ") {
			p.line("%s", l)
		}
	}
	if len(d.FindingsNew)+len(d.FindingsResolved) > 0 {
		empty = false
		p.line("")
		p.line("%s", st.bold("Findings"))
		for _, f := range d.FindingsNew {
			p.line("  %s %s %s · %s", st.red("new"), st.severity(f.Severity), f.Title, names(f.Services))
		}
		for _, f := range d.FindingsResolved {
			p.line("  %s %s %s · %s", st.green("gone"), st.severity(f.Severity), f.Title, names(f.Services))
		}
	}
	if len(d.EdgesAdded)+len(d.EdgesRemoved) > 0 {
		empty = false
		p.line("")
		p.line("%s", st.bold("Dependencies"))
		for _, e := range d.EdgesAdded {
			p.line("  %s %s → %s  %s", st.green("+"), name(e.From), name(e.To), st.dim(string(e.Source)))
		}
		for _, e := range d.EdgesRemoved {
			p.line("  %s %s → %s  %s", st.red("-"), name(e.From), name(e.To), st.dim(string(e.Source)))
		}
	}
	p.line("")
	switch {
	case empty && len(d.Unscanned) > 0:
		p.line("Nothing compared.")
	case empty:
		p.line("No changes.")
	default:
		p.line("%s", diffCounts(d))
	}
	for _, n := range d.Notes {
		p.line("%s", st.dim("Note: "+n))
	}
	return p.err
}

// DiffMarkdown writes a diff as Markdown, e.g. for a pull request or ticket.
func DiffMarkdown(w io.Writer, d model.Diff) error {
	name, names := diffNamer(d)
	p := &printer{w: w}
	esc := func(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
	code := func(s string) string {
		if s == "" {
			return ""
		}
		return "`" + strings.ReplaceAll(s, "`", "'") + "`"
	}
	p.line("## Changes from %s to %s", esc(diffSide(d.From)), esc(diffSide(d.To)))
	p.line("")
	p.line("%s", diffCounts(d))
	for _, t := range d.TargetsAdded {
		p.line("")
		p.line("- Target **%s** added", esc(t))
	}
	for _, t := range d.TargetsRemoved {
		p.line("")
		p.line("- Target **%s** removed", esc(t))
	}
	for _, u := range d.Unscanned {
		p.line("")
		p.line("- Target **%s** not compared: could not be scanned in %s (%s)", esc(u.Target), esc(u.Side), esc(u.Reason))
	}
	var added, removed []string
	for _, s := range d.Services {
		switch s.Status {
		case model.DiffAdded:
			added = append(added, s.Target+"/"+s.Name)
		case model.DiffRemoved:
			removed = append(removed, s.Target+"/"+s.Name)
		default:
			p.line("")
			p.line("### %s (%s)", esc(s.Name), esc(s.Target))
			p.line("")
			p.line("| Field | Before | After | Note |")
			p.line("|---|---|---|---|")
			for _, c := range s.Changes {
				p.line("| %s | %s | %s | %s |", esc(c.Field), esc(code(c.From)), esc(code(c.To)), esc(c.Note))
			}
		}
	}
	if len(added)+len(removed) > 0 {
		p.line("")
		p.line("### Services added or removed")
		p.line("")
		for _, s := range added {
			p.line("- added: %s", esc(s))
		}
		for _, s := range removed {
			p.line("- removed: %s", esc(s))
		}
	}
	for _, h := range d.Hosts {
		p.line("")
		p.line("### Host %s", esc(h.Target))
		p.line("")
		p.line("| Field | Before | After | Note |")
		p.line("|---|---|---|---|")
		for _, c := range h.Changes {
			p.line("| %s | %s | %s | %s |", esc(c.Field), esc(code(c.From)), esc(code(c.To)), esc(c.Note))
		}
	}
	if len(d.FindingsNew)+len(d.FindingsResolved) > 0 {
		p.line("")
		p.line("### Findings")
		p.line("")
		for _, f := range d.FindingsNew {
			p.line("- new: **%s** %s (%s)", f.Severity, esc(f.Title), esc(names(f.Services)))
		}
		for _, f := range d.FindingsResolved {
			p.line("- resolved: %s %s (%s)", f.Severity, esc(f.Title), esc(names(f.Services)))
		}
	}
	if len(d.EdgesAdded)+len(d.EdgesRemoved) > 0 {
		p.line("")
		p.line("### Dependencies")
		p.line("")
		for _, e := range d.EdgesAdded {
			p.line("- added: %s → %s (%s)", esc(name(e.From)), esc(name(e.To)), e.Source)
		}
		for _, e := range d.EdgesRemoved {
			p.line("- removed: %s → %s (%s)", esc(name(e.From)), esc(name(e.To)), e.Source)
		}
	}
	for _, n := range d.Notes {
		p.line("")
		p.line("> %s", esc(n))
	}
	return p.err
}

// shortName is the service name part of an ID ("t/container/redis" → "redis").
func shortName(id model.ServiceID) string {
	s := string(id)
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// diffNamer names services in findings and edges: the bare name, or
// "name (target)" when the diff spans several targets, where the bare name
// would be ambiguous.
func diffNamer(d model.Diff) (func(model.ServiceID) string, func([]model.ServiceID) string) {
	targets := map[string]bool{}
	for _, t := range append(slices.Clone(d.From.Targets), d.To.Targets...) {
		targets[t] = true
	}
	one := func(id model.ServiceID) string {
		if len(targets) < 2 {
			return shortName(id)
		}
		if t, _, n, err := id.Parts(); err == nil {
			return n + " (" + t + ")"
		}
		return string(id)
	}
	many := func(ids []model.ServiceID) string {
		out := make([]string, len(ids))
		for i, id := range ids {
			out[i] = one(id)
		}
		return strings.Join(out, ", ")
	}
	return one, many
}

// SnapshotRow is one line of `snapshot list`.
type SnapshotRow struct {
	Workspace, Name    string
	CreatedAt          time.Time
	Targets            []string
	Services, Findings int
	Size               int64
	Err                error
}

// SnapshotList writes the snapshot table.
func SnapshotList(w io.Writer, rows []SnapshotRow, st Style) error {
	p := &printer{w: w}
	table := [][]string{{st.bold("WORKSPACE"), st.bold("NAME"), st.bold("CREATED"), st.bold("TARGETS"), st.bold("SERVICES"), st.bold("FINDINGS"), st.bold("SIZE")}}
	for _, r := range rows {
		if r.Err != nil {
			table = append(table, []string{r.Workspace, r.Name, st.red("unreadable: " + r.Err.Error()), "", "", "", ""})
			continue
		}
		table = append(table, []string{r.Workspace, r.Name, r.CreatedAt.Local().Format("2006-01-02 15:04:05"),
			strings.Join(r.Targets, ","), fmt.Sprint(r.Services), fmt.Sprint(r.Findings), sizeText(r.Size)})
	}
	for _, l := range columns(table, "") {
		p.line("%s", strings.TrimRight(l, " "))
	}
	return p.err
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
