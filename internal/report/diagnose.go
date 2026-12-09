package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/diagnostics"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// maxEvidenceText cuts long log lines in the terminal; JSON keeps them whole.
const maxEvidenceText = 220

// DiagnoseOptions controls the text rendering of a diagnosis.
type DiagnoseOptions struct {
	Now          time.Time
	MinSeverity  model.Severity // findings below are counted but not shown
	RulesChecked int
}

// DiagnoseText writes root-cause candidates with impact chains, evidence and
// recommendations, then the findings they explain, then unexplained ones.
func DiagnoseText(w io.Writer, r model.Report, opt DiagnoseOptions) error {
	p := &printer{w: w}
	svcs := map[model.ServiceID]model.Service{}
	for _, s := range r.Services {
		svcs[s.ID] = s
	}
	byID := map[string]model.Finding{}
	for _, f := range r.Findings {
		byID[f.ID] = f
	}
	visible := func(f model.Finding) bool { return f.Severity.AtLeast(opt.MinSeverity) }

	for _, target := range r.Targets {
		for _, e := range r.Errors {
			if e.Target == target {
				p.line("✗ %s: %s failed: %s", target, e.Stage, e.Message)
			}
		}
	}

	var roots, explained, unexplained []model.Finding
	for _, f := range diagnostics.RankRootCauses(r.Findings) {
		if visible(f) {
			roots = append(roots, f)
		}
	}
	for _, f := range r.Findings {
		switch {
		case !visible(f) || f.RootCause:
		case len(f.CausedBy) > 0:
			explained = append(explained, f)
		default:
			unexplained = append(unexplained, f)
		}
	}
	hidden := 0
	for _, f := range r.Findings {
		if !visible(f) {
			hidden++
		}
	}

	if len(roots)+len(explained)+len(unexplained) == 0 {
		p.line("✓ No problems found in %s (%s checked).", plural(len(r.Services), "service"), plural(opt.RulesChecked, "rule"))
		if hidden > 0 {
			p.line("  %s below %s not shown.", plural(hidden, "finding"), opt.MinSeverity)
		}
		gapsText(p, r.Gaps)
		return p.err
	}

	if len(roots) > 0 {
		p.line("Likely root cause%s", map[bool]string{true: "s", false: ""}[len(roots) > 1])
		p.line("")
		for i, f := range roots {
			if i > 0 {
				p.line("")
			}
			findingBlock(p, f, svcs, r.Findings, opt.Now, true)
		}
	}
	if len(explained) > 0 {
		p.line("")
		p.line("Explained by other findings")
		for _, f := range explained {
			var causes []string
			for _, id := range f.CausedBy {
				if c, ok := byID[id]; ok {
					causes = append(causes, fmt.Sprintf("%s on %s", c.Title, svcName(c.Services[0], svcs)))
				}
			}
			p.line("  %-8s %s · %s ← %s", strings.ToUpper(string(f.Severity)), svcName(f.Services[0], svcs), f.Title, strings.Join(causes, ", "))
			for _, reason := range f.LinkReasons {
				p.line("           why: %s", reason)
			}
		}
	}
	if len(unexplained) > 0 {
		p.line("")
		p.line("Problems with no visible cause (the cause may be outside what StackDoctor can see)")
		p.line("")
		for i, f := range unexplained {
			if i > 0 {
				p.line("")
			}
			findingBlock(p, f, svcs, r.Findings, opt.Now, false)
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
	p.line("Findings are candidates based on the evidence shown; verify before acting.")
	gapsText(p, r.Gaps)
	return p.err
}

func findingBlock(p *printer, f model.Finding, svcs map[model.ServiceID]model.Service, all []model.Finding, now time.Time, root bool) {
	p.line("%s · %s   (confidence %s)", strings.ToUpper(string(f.Severity)), f.Title, f.Confidence)
	for _, id := range f.Services {
		p.line("  Service:   %s", svcLabel(id, svcs))
	}
	if root {
		if chain := diagnostics.ImpactChain(f, all); len(chain) > 1 {
			names := make([]string, len(chain))
			for i, id := range chain {
				names[i] = svcName(id, svcs)
			}
			p.line("  Impact:    %s", strings.Join(names, " → "))
		}
	}
	p.line("  Evidence:")
	for _, e := range f.Evidence {
		when := ""
		if !e.At.IsZero() && e.Source != "state" {
			when = " " + ago(now.Sub(e.At))
		}
		p.line("    [%s%s] %s", e.Source, when, clip(e.Text))
	}
	if len(f.Recommendation) > 0 {
		p.line("  Suggested steps (run manually, in order):")
		steps(p, f.Recommendation, true)
	}
	if len(f.Verification) > 0 {
		p.line("  Verify:")
		steps(p, f.Verification, false)
	}
}

func steps(p *printer, ss []model.Step, numbered bool) {
	for i, s := range ss {
		if numbered {
			p.line("    %d. %s", i+1, s.Text)
		} else {
			p.line("    - %s", s.Text)
		}
		if s.Command != "" {
			p.line("       $ %s", s.Command)
		}
	}
}

func gapsText(p *printer, gaps []model.CapabilityGap) {
	if len(gaps) == 0 {
		return
	}
	p.line("")
	p.line("Not checked (%d):", len(gaps))
	for _, g := range gaps {
		p.line("  - %s/%s %s: %s", g.Target, g.Provider, g.Check, g.Reason)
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
