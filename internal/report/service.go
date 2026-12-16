package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// This file renders per-service views for interactive frontends (the TUI):
// a workspace outline, the detail of one service and its collected logs.
// Like the other renderers it only formats an already redacted report.

// OutlineEntry is one row of the workspace tree: a target, a group heading or
// a service. Service is empty for headings, which cannot be selected.
type OutlineEntry struct {
	Depth   int
	Text    string
	Service model.ServiceID
	// Severity is the worst finding on the service, "" when it has none.
	Severity model.Severity
}

// Outline lists the report as target → host, failed units, Compose projects →
// services, in the same order as the scan output.
func Outline(r model.Report, opt TextOptions) []OutlineEntry {
	st := opt.Style
	states := containerStates(r)
	checks := endpointChecks(r)
	worst := worstSeverity(r.Findings)
	var out []OutlineEntry
	add := func(depth int, s model.Service, label, status string) {
		marker := " "
		if sev, ok := worst[s.ID]; ok {
			marker = st.marker(sev)
		}
		text := marker + " " + label
		if status != "" {
			text += "  " + status
		}
		out = append(out, OutlineEntry{Depth: depth, Text: text, Service: s.ID, Severity: worst[s.ID]})
	}

	for _, target := range r.Targets {
		heading := st.bold(target)
		var errs []model.TargetError
		for _, e := range r.Errors {
			if e.Target == target {
				errs = append(errs, e)
			}
		}
		if len(errs) > 0 {
			heading += "  " + st.red("✗ "+errs[0].Stage+" failed")
		}
		out = append(out, OutlineEntry{Text: heading})
		for _, e := range errs {
			out = append(out, OutlineEntry{Depth: 1, Text: st.dim(e.Stage + ": " + e.Message)})
		}

		var containers, units, declared []model.Service
		for _, s := range r.Services {
			if s.Target != target {
				continue
			}
			switch s.Kind {
			case model.KindHost:
				add(1, s, "Linux host", "")
			case model.KindSystemd:
				units = append(units, s)
			case model.KindContainer:
				containers = append(containers, s)
			case model.KindEndpoint:
				declared = append(declared, s)
			}
		}
		if len(declared) > 0 {
			out = append(out, OutlineEntry{Depth: 1, Text: st.dim("declared services")})
			for _, s := range declared {
				status := st.dim("not checked")
				if c, ok := checks[s.ID]; ok {
					status = checkText(c, st)
				}
				add(2, s, s.Name+" ("+s.Type+")", status)
			}
		}
		if len(units) > 0 {
			out = append(out, OutlineEntry{Depth: 1, Text: st.dim("failed systemd units")})
			for _, u := range units {
				add(2, u, unitName(u), st.red("failed"))
			}
		}
		for _, g := range groupByProject(containers) {
			title := g.project
			if title == "" {
				title = "standalone"
			}
			out = append(out, OutlineEntry{Depth: 1, Text: st.dim(title)})
			width := 0
			for _, s := range g.services {
				width = max(width, visibleWidth(outlineName(s)))
			}
			for _, s := range g.services {
				name := outlineName(s)
				add(2, s, name+strings.Repeat(" ", width-visibleWidth(name)), outlineStatus(st, states[s.ID], opt.Now))
			}
		}
	}
	return out
}

// outlineName is displayName, or the container name when Compose did not
// derive it from the project and service (container_name, or a container a
// failed recreate left renamed): that is the name `docker ps` shows, and two
// "backend" rows must be told apart. The compose service stays in the detail.
func outlineName(s model.Service) string {
	if s.Kind != model.KindContainer || s.ComposeService == "" || composeDefaultName(s) {
		return displayName(s)
	}
	return s.Name
}

// composeDefaultName reports whether the container name is the one Compose
// gives by default: project-service-N (v2) or project_service_N (v1).
func composeDefaultName(s model.Service) bool {
	for _, sep := range []string{"-", "_"} {
		prefix := s.Project + sep + s.ComposeService + sep
		if rest, ok := strings.CutPrefix(s.Name, prefix); ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
			return true
		}
	}
	return false
}

func outlineStatus(st Style, cs model.ContainerState, now time.Time) string {
	text := colorState(st, cs, stateText(cs, now))
	if cs.Health != "" && cs.Health != "healthy" {
		text += " " + colorHealth(st, cs.Health)
	}
	return text
}

// FindingCounts summarises findings by severity, most severe first, e.g.
// "1 critical · 2 errors". It is "no findings" when there are none.
func FindingCounts(fs []model.Finding, st Style) string {
	counts := map[model.Severity]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	var parts []string
	for i := len(model.Severities) - 1; i >= 0; i-- {
		sev := model.Severities[i]
		if n := counts[sev]; n > 0 {
			word := string(sev)
			if sev != model.SeverityCritical && sev != model.SeverityInfo {
				word = plural(n, word)
			} else {
				word = fmt.Sprintf("%d %s", n, word)
			}
			parts = append(parts, st.colorFor(sev, word))
		}
	}
	if len(parts) == 0 {
		return st.green("no findings")
	}
	return strings.Join(parts, " · ")
}

// ServiceOptions controls ServiceText and LogsText.
type ServiceOptions struct {
	Now   time.Time
	Style Style
	// LogLines is how many recent log lines ServiceText shows (0: none).
	LogLines int
}

// ServiceText writes everything known about one service: what it is, its
// state, its dependencies, the findings on it and its most recent logs.
func ServiceText(w io.Writer, r model.Report, id model.ServiceID, opt ServiceOptions) error {
	p := &printer{w: w}
	st := opt.Style
	svcs := servicesByID(r)
	s, ok := svcs[id]
	if !ok {
		p.line("Service %s is not in this report.", id)
		return p.err
	}
	p.line("%s", st.bold(svcLabel(id, svcs)))

	switch s.Kind {
	case model.KindHost:
		if h, ok := hostsByTarget(r)[s.Target]; ok {
			hostBlock(p, h, TextOptions{Now: opt.Now, Style: st})
		}
	case model.KindEndpoint:
		c, ok := endpointChecks(r)[id]
		if !ok {
			p.line("  Check:      %s", st.dim("not checked"))
			break
		}
		p.line("  Declared:   %s %s", s.Type, c.Address+c.URL)
		p.line("  Check:      %s", checkText(c, st))
		if c.HTTP != nil && c.HTTP.Body != "" {
			p.line("  Body:       %s", c.HTTP.Body)
		}
	case model.KindSystemd:
		p.line("  State:      %s", st.red("failed"))
		if d, ok := s.Meta["description"].(string); ok && d != "" {
			p.line("  Unit:       %s", d)
		}
	default:
		containerBlock(p, s, containerStates(r)[id], opt)
	}

	edges(p, st, id, r.Edges, svcs)

	var mine []model.Finding
	for _, f := range r.Findings {
		for _, fs := range f.Services {
			if fs == id {
				mine = append(mine, f)
				break
			}
		}
	}
	p.line("")
	if len(mine) == 0 {
		p.line("%s %s", st.ok(), "No findings on this service.")
	} else {
		p.line("%s", st.bold(fmt.Sprintf("Findings (%d)", len(mine))))
		dopt := DiagnoseOptions{Now: opt.Now, Style: st}
		for i, f := range mine {
			if i > 0 {
				p.line("")
			}
			findingBlock(p, f, svcs, r.Findings, dopt, f.RootCause)
			for _, why := range whyLines(f) {
				p.line("  %s", st.dim(why))
			}
		}
	}

	if opt.LogLines > 0 {
		lines, title := serviceLogs(r, s, opt)
		p.line("")
		if len(lines) == 0 {
			p.line("%s %s", st.bold(title), st.dim("(nothing collected)"))
			p.line("  %s", st.dim(NoLogsReason(r, s, opt.Style)))
		} else {
			shown := lines
			if len(shown) > opt.LogLines {
				shown = shown[len(shown)-opt.LogLines:]
			}
			p.line("%s %s", st.bold(title), st.dim(fmt.Sprintf("(last %d of %d)", len(shown), len(lines))))
			for _, l := range shown {
				p.line("  %s", l)
			}
		}
	}
	return p.err
}

// LogsText writes every log line collected for a service: container output,
// or journal error entries for a host or systemd unit.
func LogsText(w io.Writer, r model.Report, id model.ServiceID, opt ServiceOptions) error {
	p := &printer{w: w}
	s, ok := servicesByID(r)[id]
	if !ok {
		p.line("Service %s is not in this report.", id)
		return p.err
	}
	lines, title := serviceLogs(r, s, opt)
	p.line("%s · %s", opt.Style.bold(title), displayName(s))
	if len(lines) == 0 {
		p.line("  %s", opt.Style.dim("Nothing collected. "+NoLogsReason(r, s, opt.Style)))
	}
	for _, l := range lines {
		p.line("  %s", l)
	}
	return p.err
}

// LogLineText renders one container log line as LogsText does: time, then
// the text, stderr highlighted.
func LogLineText(l model.LogLine, st Style) string {
	text := l.Text
	if l.Stream == "stderr" {
		text = st.yellow(text)
	}
	return st.dim(stamp(l.At, st)) + " " + text
}

func serviceLogs(r model.Report, s model.Service, opt ServiceOptions) ([]string, string) {
	st := opt.Style
	var lines []string
	switch s.Kind {
	case model.KindHost, model.KindSystemd:
		h, ok := hostsByTarget(r)[s.Target]
		if !ok || h.journal == nil {
			return nil, "Journal errors"
		}
		unit, _ := s.Meta["unit"].(string)
		for _, e := range h.journal.Entries {
			if s.Kind == model.KindSystemd && e.Unit != unit {
				continue
			}
			src := e.Unit
			if src == "" {
				src = e.Identifier
			}
			lines = append(lines, fmt.Sprintf("%s %s %s", st.dim(stamp(e.At, st)), st.cyan(src), e.Message))
		}
		title := "Journal errors"
		if h.journal.Partial {
			title += " (own entries only)"
		}
		return lines, title
	default:
		for _, o := range r.Observations {
			if o.Service != s.ID || o.Kind != model.ObsContainerLogs {
				continue
			}
			var logs model.ContainerLogs
			if err := o.Decode(&logs); err != nil {
				continue
			}
			for _, l := range logs.Lines {
				lines = append(lines, LogLineText(l, st))
			}
		}
		return lines, "Logs"
	}
}

func containerBlock(p *printer, s model.Service, cs model.ContainerState, opt ServiceOptions) {
	st := opt.Style
	if s.Image != "" {
		p.line("  Image:      %s", s.Image)
	}
	if t := typeText(s); t != "-" {
		p.line("  Type:       %s %s", t, st.dim("("+string(s.TypeSource)+")"))
	}
	if cs.Status == "" {
		p.line("  State:      %s", st.dim("not collected"))
		return
	}
	state := colorState(st, cs, stateText(cs, opt.Now))
	if cs.Health != "" {
		h := "health " + colorHealth(st, cs.Health)
		if cs.FailingStreak > 0 {
			h += fmt.Sprintf(" (%d failed checks in a row)", cs.FailingStreak)
		}
		state += " · " + h
	}
	p.line("  State:      %s", state)
	restarts := fmt.Sprintf("%d", cs.RestartCount)
	if cs.RestartPolicy != "" {
		restarts += " " + st.dim("(policy "+cs.RestartPolicy+")")
	}
	p.line("  Restarts:   %s", restarts)
	if cs.Error != "" {
		p.line("  Error:      %s", st.red(clip(cs.Error)))
	}
	if cs.LastProbeOutput != "" && cs.Health != "healthy" {
		p.line("  Last probe: %s", clip(cs.LastProbeOutput))
	}
	if len(cs.Ports) > 0 {
		p.line("  Ports:      %s", portsText(cs.Ports))
	}
}

func edges(p *printer, st Style, id model.ServiceID, es []model.Edge, svcs map[model.ServiceID]model.Service) {
	var deps, users []string
	text := func(other model.ServiceID, e model.Edge) string {
		return svcName(other, svcs) + " " + st.dim("("+string(e.Source)+", "+string(e.Confidence)+")")
	}
	for _, e := range es {
		switch id {
		case e.From:
			deps = append(deps, text(e.To, e))
		case e.To:
			users = append(users, text(e.From, e))
		}
	}
	sort.Strings(deps)
	sort.Strings(users)
	if len(deps) > 0 {
		p.line("  Depends on: %s", strings.Join(deps, ", "))
	}
	if len(users) > 0 {
		p.line("  Used by:    %s", strings.Join(users, ", "))
	}
}

func servicesByID(r model.Report) map[model.ServiceID]model.Service {
	m := make(map[model.ServiceID]model.Service, len(r.Services))
	for _, s := range r.Services {
		m[s.ID] = s
	}
	return m
}

func containerStates(r model.Report) map[model.ServiceID]model.ContainerState {
	m := map[model.ServiceID]model.ContainerState{}
	for _, o := range r.Observations {
		if o.Kind != model.ObsContainerState {
			continue
		}
		var cs model.ContainerState
		if err := o.Decode(&cs); err == nil {
			m[o.Service] = cs
		}
	}
	return m
}

func worstSeverity(fs []model.Finding) map[model.ServiceID]model.Severity {
	m := map[model.ServiceID]model.Severity{}
	for _, f := range fs {
		for _, id := range f.Services {
			if cur, ok := m[id]; !ok || f.Severity.Rank() > cur.Rank() {
				m[id] = f.Severity
			}
		}
	}
	return m
}

func unitName(s model.Service) string {
	if u, ok := s.Meta["unit"].(string); ok && u != "" {
		return u
	}
	return s.Name
}

// stamp formats a log time in st.Location, or in the timezone it was
// recorded in.
func stamp(t time.Time, st Style) string {
	if t.IsZero() {
		return strings.Repeat(" ", 15)
	}
	if st.Location != nil {
		t = t.In(st.Location)
	}
	return t.Format("Jan 02 15:04:05")
}

func endpointChecks(r model.Report) map[model.ServiceID]model.EndpointCheck {
	out := map[model.ServiceID]model.EndpointCheck{}
	for _, o := range r.Observations {
		if o.Kind != model.ObsEndpointCheck {
			continue
		}
		var c model.EndpointCheck
		if err := o.Decode(&c); err == nil {
			out[o.Service] = c
		}
	}
	return out
}

// NoLogsReason says why no log lines were collected for a service: the read
// failed (the provider's gap for it), the container never started or wrote
// nothing in the window, collection failed on the target, or this kind of
// service has no logs.
func NoLogsReason(r model.Report, s model.Service, st Style) string {
	if s.Kind == model.KindHost || s.Kind == model.KindSystemd {
		for _, g := range r.Gaps {
			if g.Target == s.Target && g.Check == "journal" {
				return "The journal could not be read: " + g.Reason
			}
		}
		if h, ok := hostsByTarget(r)[s.Target]; ok && h.journal != nil {
			return "The journal has no error entries in the window."
		}
		return targetFailure(r, s.Target, "The journal was not read on this target.")
	}
	for _, g := range r.Gaps {
		if g.Service == s.ID && (strings.HasPrefix(g.Check, "logs") || strings.HasPrefix(g.Check, "inspect")) {
			return "The logs could not be read: " + g.Reason
		}
	}
	for _, o := range r.Observations {
		if o.Service != s.ID || o.Kind != model.ObsContainerLogs {
			continue
		}
		if cs, ok := containerStates(r)[s.ID]; ok && cs.Status == "created" {
			return "The container was created but never started, so it has no output."
		}
		var logs model.ContainerLogs
		if err := o.Decode(&logs); err == nil && !logs.Since.IsZero() {
			return "No output since " + stamp(logs.Since, st) + " (the scan window)."
		}
		return "No output in the scan window."
	}
	switch s.Kind {
	case model.KindContainer, model.KindWorkload:
		for _, g := range r.Gaps {
			if g.Target == s.Target && g.Check == "logs" {
				return "Logs were not read for this service: " + g.Reason
			}
		}
		return targetFailure(r, s.Target, "Logs were not collected for this service.")
	default:
		return "This kind of service has no logs; Causewalk only checks it."
	}
}

func targetFailure(r model.Report, target, otherwise string) string {
	for _, e := range r.Errors {
		if e.Target == target {
			return fmt.Sprintf("Collection on %s failed (%s): %s", target, e.Stage, e.Message)
		}
	}
	return otherwise
}
