package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// hostData is what the linux provider observed on one target.
type hostData struct {
	facts   *model.HostFacts
	journal *model.HostJournal
}

func hostsByTarget(r model.Report) map[string]*hostData {
	out := map[string]*hostData{}
	get := func(t string) *hostData {
		if out[t] == nil {
			out[t] = &hostData{}
		}
		return out[t]
	}
	for _, o := range r.Observations {
		switch o.Kind {
		case model.ObsHostFacts:
			var f model.HostFacts
			if err := o.Decode(&f); err == nil {
				get(o.Target).facts = &f
			}
		case model.ObsHostJournal:
			var j model.HostJournal
			if err := o.Decode(&j); err == nil {
				get(o.Target).journal = &j
			}
		}
	}
	return out
}

// hostBlock prints the Linux host section of a target.
func hostBlock(p *printer, h *hostData, opt TextOptions) {
	st := opt.Style
	f := h.facts
	if f == nil {
		return
	}
	p.line("  %s Linux host", st.ok())

	var sys []string
	for _, s := range []string{f.OS, strings.TrimSpace(f.Kernel + " " + f.Arch)} {
		if s != "" {
			sys = append(sys, s)
		}
	}
	if f.CPUs > 0 {
		sys = append(sys, plural(f.CPUs, "CPU"))
	}
	if f.UptimeSeconds > 0 {
		sys = append(sys, "up "+strings.Trim(age(time.Duration(f.UptimeSeconds)*time.Second), "()"))
	}
	p.line("    System:    %s", strings.Join(sys, " · "))

	if l := f.Load; l != nil {
		text := fmt.Sprintf("%.2f %.2f %.2f", l.Load1, l.Load5, l.Load15)
		if f.CPUs > 0 && l.Load5/float64(f.CPUs) >= 2 {
			text = st.yellow(text)
		}
		p.line("    Load:      %s", text)
	}
	if m := f.Memory; m != nil && m.TotalBytes > 0 {
		pct := float64(m.AvailableBytes) / float64(m.TotalBytes) * 100
		text := fmt.Sprintf("%s available of %s (%.0f%%)", size(m.AvailableBytes), size(m.TotalBytes), pct)
		switch {
		case pct < 5:
			text = st.red(text)
		case pct < 10:
			text = st.yellow(text)
		}
		if m.SwapTotalBytes > 0 {
			text += fmt.Sprintf(" · swap %s of %s used", size(m.SwapTotalBytes-m.SwapFreeBytes), size(m.SwapTotalBytes))
		}
		p.line("    Memory:    %s", text)
	}
	if pr := f.Pressure; pr != nil {
		var parts []string
		for _, x := range []struct {
			name string
			psi  *model.PSI
		}{{"cpu", pr.CPU}, {"memory", pr.Memory}, {"io", pr.IO}} {
			if x.psi != nil {
				v := fmt.Sprintf("%s %.1f%%", x.name, x.psi.SomeAvg60)
				if x.psi.SomeAvg60 >= 20 {
					v = st.yellow(v)
				}
				parts = append(parts, v)
			}
		}
		if len(parts) > 0 {
			p.line("    Stalls:    %s %s", strings.Join(parts, " · "), st.dim("(share of the last 60 s tasks waited)"))
		}
	}

	if len(f.Filesystems) > 0 {
		p.line("    Disks:")
		rows := [][]string{{st.dim("MOUNT"), st.dim("TYPE"), st.dim("SIZE"), st.dim("FREE"), st.dim("USED"), st.dim("INODES")}}
		for _, fs := range f.Filesystems {
			used := fmt.Sprintf("%.0f%%", fs.UsePercent)
			switch {
			case fs.UsePercent >= 95:
				used = st.red(used)
			case fs.UsePercent >= 90:
				used = st.yellow(used)
			}
			inodes := "-"
			if fs.Inodes > 0 {
				inodes = fmt.Sprintf("%.0f%%", fs.InodeUsePct)
				if fs.InodeUsePct >= 90 {
					inodes = st.yellow(inodes)
				}
			}
			rows = append(rows, []string{fs.Mount, fs.Type, size(fs.SizeBytes), size(fs.AvailBytes), used, inodes})
		}
		for _, row := range columns(rows, "      ") {
			p.line("%s", row)
		}
	}

	if f.FailedUnits != nil {
		if len(f.FailedUnits) == 0 {
			p.line("    Failed systemd units: %s", st.green("none"))
		} else {
			names := make([]string, len(f.FailedUnits))
			for i, u := range f.FailedUnits {
				names[i] = u.Name
			}
			p.line("    Failed systemd units: %s", st.red(strings.Join(names, ", ")))
		}
	}
	if len(f.Listeners) > 0 {
		p.line("    Listening: %s", listenersText(f.Listeners))
	}
	if j := h.journal; j != nil {
		p.line("    Journal:   %s", journalText(j, opt))
	}
}

// listenersText lists listening TCP ports once each, with the process when
// known; ports bound to loopback only are marked.
func listenersText(ls []model.Listener) string {
	type port struct {
		proc  string
		local bool
	}
	ports := map[int]*port{}
	for _, l := range ls {
		loop := strings.HasPrefix(l.Address, "127.") || l.Address == "::1"
		p, ok := ports[l.Port]
		if !ok {
			p = &port{local: true}
			ports[l.Port] = p
		}
		p.local = p.local && loop
		if p.proc == "" {
			p.proc = l.Process
		}
	}
	nums := make([]int, 0, len(ports))
	for n := range ports {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	const show = 15
	var parts []string
	for i, n := range nums {
		if i == show {
			parts = append(parts, fmt.Sprintf("… %d more", len(nums)-show))
			break
		}
		s := strconv.Itoa(n)
		if p := ports[n]; p.proc != "" {
			s += " " + p.proc
		}
		if ports[n].local {
			s += " (local)"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

func journalText(j *model.HostJournal, opt TextOptions) string {
	st := opt.Style
	window := strings.Trim(age(opt.Now.Sub(j.Since)), "()")
	if len(j.Entries) == 0 {
		text := st.green("no error entries") + " in the last " + window
		if j.Partial {
			text += st.dim(" (own entries only)")
		}
		return text
	}
	count := map[string]int{}
	for _, e := range j.Entries {
		src := e.Unit
		if src == "" {
			src = e.Identifier
		}
		if src == "" {
			src = "unknown"
		}
		count[src]++
	}
	srcs := make([]string, 0, len(count))
	for s := range count {
		srcs = append(srcs, s)
	}
	sort.Slice(srcs, func(a, b int) bool {
		if count[srcs[a]] != count[srcs[b]] {
			return count[srcs[a]] > count[srcs[b]]
		}
		return srcs[a] < srcs[b]
	})
	if len(srcs) > 4 {
		srcs = srcs[:4]
	}
	top := make([]string, len(srcs))
	for i, s := range srcs {
		top[i] = fmt.Sprintf("%s ×%d", s, count[s])
	}
	n := strconv.Itoa(len(j.Entries))
	if j.Truncated {
		n += "+"
	}
	if len(j.Entries) == 1 {
		n += " error entry"
	} else {
		n += " error entries"
	}
	text := st.yellow(n) + " in the last " + window + " (" + strings.Join(top, ", ") + ")"
	if j.Partial {
		text += st.dim(" (own entries only)")
	}
	return text
}

// size formats bytes like df -h.
func size(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}
