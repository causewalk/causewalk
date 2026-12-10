package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// notChecked prints what StackDoctor could not see: identical gaps are merged
// (one line per target, provider, check and reason, with a count) so a missing
// permission on 40 containers is one actionable line, not 40.
func notChecked(p *printer, r model.Report, st Style) {
	type key struct{ target, provider, check, reason string }
	counts := map[key]int{}
	var order []key
	for _, g := range r.Gaps {
		k := key{g.Target, g.Provider, g.Check, g.Reason}
		if counts[k] == 0 {
			order = append(order, k)
		}
		counts[k]++
	}
	if len(order) == 0 {
		return
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.target != b.target {
			return a.target < b.target
		}
		if a.provider != b.provider {
			return a.provider < b.provider
		}
		return a.check < b.check
	})
	p.line("")
	p.line("%s", st.bold(fmt.Sprintf("Not checked (%s)", plural(len(r.Gaps), "gap"))))
	p.line("%s", st.dim("  Findings can be missing where StackDoctor could not look."))
	for _, k := range order {
		n := ""
		if c := counts[k]; c > 1 {
			n = st.dim(fmt.Sprintf(" (×%d)", c))
		}
		p.line("  %s %s %s: %s%s", st.yellow("!"), st.dim(k.target+"/"+k.provider), k.check, k.reason, n)
	}
}

// targetErrors prints targets or stages that failed completely.
func targetErrors(p *printer, r model.Report, st Style) {
	for _, e := range r.Errors {
		p.line("%s %s: %s failed: %s", st.fail(), st.bold(e.Target), e.Stage, e.Message)
	}
}

// scopeLine names the workspace environment a report covers, if any.
func scopeLine(p *printer, r model.Report, st Style) {
	switch {
	case r.Environment != "" && r.Workspace != "":
		p.line("%s", st.dim(fmt.Sprintf("Environment %s · workspace %s · %s", r.Environment, r.Workspace, plural(len(r.Targets), "target"))))
	case r.Workspace != "":
		p.line("%s", st.dim("Workspace "+r.Workspace))
	default:
		return
	}
	p.line("")
}

// TargetStatus classifies each target of a report: failed (nothing could be
// collected), partial (some stage failed but data came back) or ok.
func TargetStatus(r model.Report) (ok, partial, failed []string) {
	hasData := map[string]bool{}
	for _, s := range r.Services {
		hasData[s.Target] = true
	}
	for _, o := range r.Observations {
		hasData[o.Target] = true
	}
	hasErr := map[string]bool{}
	for _, e := range r.Errors {
		hasErr[e.Target] = true
	}
	for _, t := range r.Targets {
		switch {
		case hasErr[t] && !hasData[t]:
			failed = append(failed, t)
		case hasErr[t]:
			partial = append(partial, t)
		default:
			ok = append(ok, t)
		}
	}
	return ok, partial, failed
}

// targetSummary is one line on how the targets of a multi-target run fared,
// e.g. "3 targets: 2 scanned, 1 failed (prod-db)". Empty for a single target
// without errors.
func targetSummary(r model.Report, st Style) string {
	ok, partial, failed := TargetStatus(r)
	if len(r.Targets) < 2 && len(partial)+len(failed) == 0 {
		return ""
	}
	parts := []string{fmt.Sprintf("%d scanned", len(ok))}
	if len(partial) > 0 {
		parts = append(parts, st.yellow(fmt.Sprintf("%d partly (%s)", len(partial), strings.Join(partial, ", "))))
	}
	if len(failed) > 0 {
		parts = append(parts, st.red(fmt.Sprintf("%d failed (%s)", len(failed), strings.Join(failed, ", "))))
	}
	return plural(len(r.Targets), "target") + ": " + strings.Join(parts, ", ") + "."
}
