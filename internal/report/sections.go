package report

import (
	"fmt"
	"sort"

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
