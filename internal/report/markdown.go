package report

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Markdown output ends up in tickets, pull requests and CI job summaries,
// where it is rendered as HTML. Everything that comes from a target (names,
// messages, log lines) is either escaped or put in a code span or block, so
// it cannot inject links, images or HTML into the rendered page.

// mdText escapes text for Markdown inline context, tables included: Markdown
// punctuation and HTML are backslash-escaped and line breaks become spaces.
// An underscore inside a word (compose_depends_on) cannot start emphasis in
// GitHub Flavored Markdown and is left as is, to keep the source readable.
func mdText(s string) string {
	rs := []rune(s)
	word := func(i int) bool {
		return i >= 0 && i < len(rs) && (unicode.IsLetter(rs[i]) || unicode.IsDigit(rs[i]))
	}
	var b strings.Builder
	for i, r := range rs {
		switch r {
		case '_':
			if !word(i-1) || !word(i+1) {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		case '\\', '`', '*', '[', ']', '<', '>', '|', '#', '~', '&', '!':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// longestRun is the longest run of c in s.
func longestRun(s string, c rune) int {
	best, n := 0, 0
	for _, r := range s {
		if r == c {
			n++
			best = max(best, n)
		} else {
			n = 0
		}
	}
	return best
}

// mdCode renders s as a code span that its own backticks cannot close. Pipes
// are escaped so the span also works inside a table cell.
func mdCode(s string) string {
	if s == "" {
		return ""
	}
	s = strings.NewReplacer("\n", " ", "\r", " ", "|", `\|`).Replace(s)
	fence := strings.Repeat("`", longestRun(s, '`')+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// mdBlock writes lines as a fenced code block indented by indent; the fence is
// longer than any backtick run in the content.
func mdBlock(p *printer, indent, lang string, lines []string) {
	n := 3
	for _, l := range lines {
		n = max(n, longestRun(l, '`')+1)
	}
	fence := strings.Repeat("`", n)
	p.line("%s%s%s", indent, fence, lang)
	for _, l := range lines {
		p.line("%s%s", indent, l)
	}
	p.line("%s%s", indent, fence)
}

// mdTime is an absolute time: a report read later must not say "6m ago".
func mdTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// DiagnoseMarkdown writes a diagnosis as Markdown for a ticket, a pull request
// or a CI job summary: the same sections as DiagnoseText, with absolute times.
func DiagnoseMarkdown(w io.Writer, r model.Report, opt DiagnoseOptions) error {
	p := &printer{w: w}
	svcs := map[model.ServiceID]model.Service{}
	for _, s := range r.Services {
		svcs[s.ID] = s
	}
	byID := map[string]model.Finding{}
	for _, f := range r.Findings {
		byID[f.ID] = f
	}
	roots, explained, unexplained, hidden := classify(r, opt.MinSeverity)

	p.line("## Causewalk diagnosis")
	p.line("")
	meta := []string{"Generated " + mdTime(r.GeneratedAt)}
	if r.Workspace != "" {
		meta = append(meta, "workspace "+mdCode(r.Workspace))
	}
	if r.Environment != "" {
		meta = append(meta, "environment "+mdCode(r.Environment))
	}
	if len(r.Targets) > 0 {
		ts := make([]string, len(r.Targets))
		for i, t := range r.Targets {
			ts[i] = mdCode(t)
		}
		meta = append(meta, map[bool]string{true: "targets ", false: "target "}[len(ts) > 1]+strings.Join(ts, ", "))
	}
	meta = append(meta, plural(len(r.Services), "service"), plural(opt.RulesChecked, "rule")+" checked")
	if r.CausewalkVersion != "" {
		meta = append(meta, "Causewalk "+mdText(r.CausewalkVersion))
	}
	p.line("%s", strings.Join(meta, " · "))
	p.line("")

	if total := len(roots) + len(explained) + len(unexplained); total == 0 {
		p.line("**No problems found.**")
	} else {
		p.line("**%s, %s, %s.**", plural(len(roots), "root-cause candidate"), plural(len(explained), "related finding"),
			plural(len(unexplained), "unexplained finding"))
	}
	var notes []string
	if hidden > 0 {
		notes = append(notes, fmt.Sprintf("%s below %s not shown.", plural(hidden, "finding"), opt.MinSeverity))
	}
	if line := targetSummary(r, Style{}); line != "" {
		notes = append(notes, mdText(line))
	}
	if len(notes) > 0 {
		p.line("")
		p.line("%s", strings.Join(notes, " "))
	}
	p.line("")
	p.line("> Findings are candidates based on the evidence shown; verify before acting. Causewalk only reads: suggested steps are never run.")

	if len(r.Errors) > 0 {
		p.line("")
		p.line("### Target errors")
		p.line("")
		for _, e := range r.Errors {
			p.line("- %s: %s failed: %s", mdCode(e.Target), mdText(e.Stage), mdText(e.Message))
		}
	}
	if len(roots) > 0 {
		p.line("")
		p.line("### Likely root cause%s", map[bool]string{true: "s", false: ""}[len(roots) > 1])
		for _, f := range roots {
			mdFinding(p, f, svcs, r.Findings, true)
		}
	}
	if len(explained) > 0 {
		p.line("")
		p.line("### Explained by other findings")
		p.line("")
		p.line("| Severity | Service | Finding | Likely caused by |")
		p.line("|---|---|---|---|")
		for _, f := range explained {
			var causes []string
			for _, id := range f.CausedBy {
				if c, ok := byID[id]; ok {
					causes = append(causes, mdText(c.Title)+" on "+mdText(svcName(c.Services[0], svcs)))
				}
			}
			p.line("| %s | %s | %s | %s |", strings.ToUpper(string(f.Severity)), mdText(svcName(f.Services[0], svcs)),
				mdText(f.Title), strings.Join(causes, "; "))
		}
		p.line("")
		p.line("<details><summary>Why these links</summary>")
		p.line("")
		for _, f := range explained {
			p.line("- **%s · %s**", mdText(svcName(f.Services[0], svcs)), mdText(f.Title))
			for _, why := range whyLines(f) {
				p.line("  - %s", mdText(why))
			}
		}
		p.line("")
		p.line("</details>")
	}
	if len(unexplained) > 0 {
		p.line("")
		p.line("### Problems with no visible cause")
		p.line("")
		p.line("The cause may be outside what Causewalk can see.")
		for _, f := range unexplained {
			mdFinding(p, f, svcs, r.Findings, false)
		}
	}
	if groups := groupGaps(r.Gaps); len(groups) > 0 {
		p.line("")
		p.line("### Not checked (%s)", plural(len(r.Gaps), "gap"))
		p.line("")
		p.line("Findings can be missing where Causewalk could not look.")
		p.line("")
		for _, g := range groups {
			n := ""
			if g.count > 1 {
				n = fmt.Sprintf(" (×%d)", g.count)
			}
			p.line("- %s %s: %s%s", mdCode(g.target+"/"+g.provider), mdText(g.check), mdText(g.reason), n)
		}
	}
	return p.err
}

func mdFinding(p *printer, f model.Finding, svcs map[model.ServiceID]model.Service, all []model.Finding, root bool) {
	p.line("")
	p.line("#### %s · %s", strings.ToUpper(string(f.Severity)), mdText(f.Title))
	p.line("")
	p.line("- **Confidence:** %s", f.Confidence)
	if f.Origin != "" {
		p.line("- **Rule from:** %s", mdCode(f.Origin))
	}
	for _, id := range f.Services {
		p.line("- **Service:** %s", mdText(svcLabel(id, svcs)))
	}
	if root {
		if reach := diagnostics.ImpactReach(f, all); len(reach) > 1 {
			names := make([]string, len(reach))
			weakest := model.ConfidenceHigh
			for i, x := range reach {
				names[i] = mdText(svcName(x.Service, svcs))
				if x.Confidence.Rank() < weakest.Rank() {
					weakest = x.Confidence
				}
			}
			line := strings.Join(names, " → ")
			if weakest != model.ConfidenceHigh {
				line += " (weakest link " + string(weakest) + ")"
			}
			p.line("- **Impact:** %s", line)
		}
	}
	if len(f.Evidence) > 0 {
		p.line("")
		p.line("**Evidence**")
		p.line("")
		lines := make([]string, len(f.Evidence))
		for i, e := range f.Evidence {
			src := e.Source
			if !e.At.IsZero() && (e.Source == "logs" || e.Source == "events") {
				src += " " + mdTime(e.At)
			}
			lines[i] = "[" + src + "] " + clip(strings.ReplaceAll(e.Text, "\n", " "))
		}
		mdBlock(p, "", "text", lines)
	}
	if len(f.Recommendation) > 0 {
		p.line("")
		p.line("**Suggested steps** (run manually, in order)")
		p.line("")
		mdSteps(p, f.Recommendation, true)
	}
	if len(f.Verification) > 0 {
		p.line("")
		p.line("**Verify**")
		p.line("")
		mdSteps(p, f.Verification, false)
	}
}

func mdSteps(p *printer, ss []model.Step, numbered bool) {
	for i, s := range ss {
		marker := "-"
		if numbered {
			marker = fmt.Sprintf("%d.", i+1)
		}
		p.line("%s %s", marker, mdText(s.Text))
		if s.Command != "" {
			p.line("")
			mdBlock(p, strings.Repeat(" ", len(marker)+1), "sh", strings.Split(s.Command, "\n"))
			if i < len(ss)-1 {
				p.line("")
			}
		}
	}
}
