package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// maxEvidenceText cuts long log lines in the terminal; JSON keeps them whole.
const maxEvidenceText = 220

// DiagnoseOptions controls the text rendering of a diagnosis.
type DiagnoseOptions struct {
	Now          time.Time
	MinSeverity  model.Severity // findings below are counted but not shown
	RulesChecked int
	Style        Style
}

// DiagnoseText writes root-cause candidates with impact chains, evidence and
// recommendations, then the findings they explain, then unexplained ones.
func DiagnoseText(w io.Writer, r model.Report, opt DiagnoseOptions) error {
	p := &printer{w: w}
	st := opt.Style
	svcs := map[model.ServiceID]model.Service{}
	for _, s := range r.Services {
		svcs[s.ID] = s
	}
	byID := map[string]model.Finding{}
	for _, f := range r.Findings {
		byID[f.ID] = f
	}
	scopeLine(p, r, st)
	targetErrors(p, r, st)

	roots, explained, unexplained, hidden := classify(r, opt.MinSeverity)

	if len(roots)+len(explained)+len(unexplained) == 0 {
		p.line("%s No problems found in %s (%s checked).", st.ok(), plural(len(r.Services), "service"), plural(opt.RulesChecked, "rule"))
		if hidden > 0 {
			p.line("  %s below %s not shown.", plural(hidden, "finding"), opt.MinSeverity)
		}
		if line := targetSummary(r, st); line != "" {
			p.line("%s", line)
		}
		notChecked(p, r, st)
		return p.err
	}

	if len(roots) > 0 {
		p.line("%s", st.bold("Likely root cause"+map[bool]string{true: "s", false: ""}[len(roots) > 1]))
		p.line("")
		for i, f := range roots {
			if i > 0 {
				p.line("")
			}
			findingBlock(p, f, svcs, r.Findings, opt, true)
		}
	}
	if len(explained) > 0 {
		p.line("")
		p.line("%s", st.bold("Explained by other findings"))
		for _, f := range explained {
			var causes []string
			for _, id := range f.CausedBy {
				if c, ok := byID[id]; ok {
					causes = append(causes, fmt.Sprintf("%s on %s", c.Title, svcName(c.Services[0], svcs)))
				}
			}
			pad := strings.Repeat(" ", max(0, 8-len(f.Severity)))
			p.line("  %s%s %s · %s %s %s", st.severity(f.Severity), pad, st.bold(svcName(f.Services[0], svcs)), f.Title, st.dim("←"), strings.Join(causes, ", "))
			for _, why := range whyLines(f) {
				p.line("           %s", st.dim(why))
			}
		}
	}
	if len(unexplained) > 0 {
		p.line("")
		p.line("%s %s", st.bold("Problems with no visible cause"), st.dim("(the cause may be outside what Causewalk can see)"))
		p.line("")
		for i, f := range unexplained {
			if i > 0 {
				p.line("")
			}
			findingBlock(p, f, svcs, r.Findings, opt, false)
		}
	}

	p.line("")
	summaryLine := fmt.Sprintf("%s, %s, %s across %s.",
		plural(len(roots), "root-cause candidate"), plural(len(explained), "related finding"),
		plural(len(unexplained), "unexplained finding"), plural(len(r.Services), "service"))
	if hidden > 0 {
		summaryLine += fmt.Sprintf(" %s below %s not shown.", plural(hidden, "finding"), opt.MinSeverity)
	}
	p.line("%s", summaryLine)
	if line := targetSummary(r, st); line != "" {
		p.line("%s", line)
	}
	p.line("%s", st.dim("Findings are candidates based on the evidence shown; verify before acting."))
	notChecked(p, r, st)
	return p.err
}

func findingBlock(p *printer, f model.Finding, svcs map[model.ServiceID]model.Service, all []model.Finding, opt DiagnoseOptions, root bool) {
	st, now := opt.Style, opt.Now
	meta := "(confidence " + string(f.Confidence)
	if f.Origin != "" {
		meta += ", rule from " + f.Origin
	}
	p.line("%s · %s   %s", st.severity(f.Severity), st.bold(f.Title), st.dim(meta+")"))
	for _, id := range f.Services {
		p.line("  Service:   %s", svcLabel(id, svcs))
	}
	if root {
		if reach := diagnostics.ImpactReach(f, all); len(reach) > 1 {
			names := make([]string, len(reach))
			weakest := model.ConfidenceHigh
			for i, x := range reach {
				names[i] = svcName(x.Service, svcs)
				if x.Confidence.Rank() < weakest.Rank() {
					weakest = x.Confidence
				}
			}
			line := strings.Join(names, st.dim(" → "))
			if weakest != model.ConfidenceHigh {
				line += st.dim(" (weakest link " + string(weakest) + ")")
			}
			p.line("  Impact:    %s", line)
		}
	}
	p.line("  Evidence:")
	for _, e := range f.Evidence {
		when := ""
		if !e.At.IsZero() && (e.Source == "logs" || e.Source == "events") {
			when = " " + ago(now.Sub(e.At))
		}
		p.line("    %s %s", st.dim("["+e.Source+when+"]"), clip(e.Text))
	}
	if len(f.Recommendation) > 0 {
		p.line("  Suggested steps %s", st.dim("(run manually, in order):"))
		steps(p, st, f.Recommendation, true)
	}
	if len(f.Verification) > 0 {
		p.line("  Verify:")
		steps(p, st, f.Verification, false)
	}
}

func steps(p *printer, st Style, ss []model.Step, numbered bool) {
	for i, s := range ss {
		if numbered {
			p.line("    %d. %s", i+1, s.Text)
		} else {
			p.line("    - %s", s.Text)
		}
		if s.Command != "" {
			p.line("       %s", st.cyan("$ "+s.Command))
		}
	}
}

func svcName(id model.ServiceID, svcs map[model.ServiceID]model.Service) string {
	if s, ok := svcs[id]; ok {
		return s.Name
	}
	if _, _, n, err := id.Parts(); err == nil {
		return n
	}
	return string(id)
}

func svcLabel(id model.ServiceID, svcs map[model.ServiceID]model.Service) string {
	s, ok := svcs[id]
	if !ok {
		return svcName(id, svcs)
	}
	label := s.Name
	switch s.Kind {
	case model.KindHost:
		return "host " + s.Name
	case model.KindSystemd:
		if u, ok := s.Meta["unit"].(string); ok {
			label = u
		}
		label = "systemd unit " + label
		if s.Target != "" {
			label += " · target " + s.Target
		}
		return label
	}
	if s.Type != "" {
		label += " (" + s.Type + ")"
	}
	if s.Project != "" {
		label += " · compose " + s.Project
	}
	if len(s.Target) > 0 {
		label += " · target " + s.Target
	}
	return label
}

func ago(d time.Duration) string {
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxEvidenceText {
		return string(r[:maxEvidenceText-1]) + "…"
	}
	return s
}

// classify splits the findings at or above minSev into ranked root-cause
// candidates, findings explained by others and findings with no visible
// cause, and counts the ones below minSev.
func classify(r model.Report, minSev model.Severity) (roots, explained, unexplained []model.Finding, hidden int) {
	visible := func(f model.Finding) bool { return f.Severity.AtLeast(minSev) }
	for _, f := range diagnostics.RankRootCauses(r.Findings) {
		if visible(f) {
			roots = append(roots, f)
		}
	}
	for _, f := range r.Findings {
		switch {
		case !visible(f):
			hidden++
		case f.RootCause:
		case len(f.CausedBy) > 0:
			explained = append(explained, f)
		default:
			unexplained = append(unexplained, f)
		}
	}
	return roots, explained, unexplained, hidden
}

// whyLines explains a finding's correlation links, strongest first. Reports
// without structured links (older snapshots) fall back to the plain reasons.
func whyLines(f model.Finding) []string {
	var out []string
	if len(f.Links) == 0 {
		for _, r := range f.LinkReasons {
			out = append(out, "why: "+r)
		}
		return out
	}
	for _, l := range f.Links {
		out = append(out, fmt.Sprintf("why (%s): %s", l.Confidence, l.Reason))
	}
	return out
}
