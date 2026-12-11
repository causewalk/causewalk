package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// JSON writes the report as indented JSON (the public schema).
func JSON(w io.Writer, r model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// TextOptions controls human-readable output.
type TextOptions struct {
	Now   time.Time
	Style Style
}

// ScanText writes a human-readable scan summary.
func ScanText(w io.Writer, r model.Report, opt TextOptions) error {
	p := &printer{w: w}
	st := opt.Style
	states := map[model.ServiceID]model.ContainerState{}
	engines := map[string]model.DockerEngine{}
	checks := endpointChecks(r)
	for _, o := range r.Observations {
		switch o.Kind {
		case model.ObsContainerState:
			var st model.ContainerState
			if err := o.Decode(&st); err == nil {
				states[o.Service] = st
			}
		case model.ObsDockerEngine:
			var en model.DockerEngine
			if err := o.Decode(&en); err == nil {
				engines[o.Target] = en
			}
		}
	}

	scopeLine(p, r, st)
	hosts := hostsByTarget(r)
	for i, target := range r.Targets {
		if i > 0 {
			p.line("")
		}
		p.line("%s", st.bold("Target: "+target))
		for _, e := range r.Errors {
			if e.Target == target {
				p.line("  %s %s failed: %s", st.fail(), e.Stage, e.Message)
			}
		}
		if h, ok := hosts[target]; ok {
			hostBlock(p, h, opt)
		}
		if en, ok := engines[target]; ok {
			p.line("  %s Docker environment detected", st.ok())
			if en.Context != "" {
				p.line("    Context:       %s", en.Context)
			}
			if en.Via != "" {
				p.line("    Connected via: %s → %s", en.Via, en.Host)
			} else {
				p.line("    Connected via: %s", en.Host)
			}
			engine := "Docker " + en.Version
			if en.Platform != "" {
				engine += " · " + en.Platform
			}
			p.line("    Engine:        %s (API %s, %s/%s)", engine, en.APIVersion, en.OS, en.Arch)
		}

		declaredBlock(p, r, target, checks, st)

		var svcs []model.Service
		for _, s := range r.Services {
			if s.Target == target && s.Kind == model.KindContainer {
				svcs = append(svcs, s)
			}
		}
		if len(svcs) == 0 {
			if _, ok := engines[target]; ok {
				p.line("")
				p.line("  No containers found.")
			}
			continue
		}
		p.line("")
		p.line("  Discovered %s: %s", plural(len(svcs), "container"), summary(svcs, states))
		for _, g := range groupByProject(svcs) {
			p.line("")
			if g.project == "" {
				p.line("  %s", st.bold(fmt.Sprintf("Standalone containers (%d)", len(g.services))))
			} else {
				p.line("  %s (%s)", st.bold("Compose project: "+g.project), plural(len(g.services), "container"))
			}
			for _, row := range table(g.services, states, opt) {
				p.line("%s", row)
			}
		}
	}

	if line := targetSummary(r, st); line != "" {
		p.line("")
		p.line("%s", line)
	}
	notChecked(p, r, st)
	return p.err
}

// declaredBlock lists the services declared on a target (causewalk service
// add) with the result of checking them.
func declaredBlock(p *printer, r model.Report, target string, checks map[model.ServiceID]model.EndpointCheck, st Style) {
	rows := [][]string{{st.dim("SERVICE"), st.dim("TYPE"), st.dim("ADDRESS"), st.dim("CHECK")}}
	for _, s := range r.Services {
		if s.Target != target || s.Kind != model.KindEndpoint {
			continue
		}
		c, ok := checks[s.ID]
		res, addr := st.dim("not checked"), "-"
		if ok {
			addr = c.Address + c.URL
			res = checkText(c, st)
		}
		rows = append(rows, []string{s.Name, s.Type, addr, res})
	}
	if len(rows) == 1 {
		return
	}
	p.line("")
	p.line("  %s", st.bold(fmt.Sprintf("Declared services (%d)", len(rows)-1)))
	for _, row := range columns(rows, "    ") {
		p.line("%s", row)
	}
}

func checkText(c model.EndpointCheck, st Style) string {
	ms := fmt.Sprintf(" (%d ms)", c.LatencyMS)
	switch {
	case !c.Reachable:
		return st.red("unreachable: " + c.Error)
	case c.HTTP == nil:
		return st.green("reachable") + st.dim(ms)
	case c.HTTP.Healthy():
		return st.green("HTTP "+strconv.Itoa(c.HTTP.Status)) + st.dim(ms)
	case c.HTTP.Status >= 500:
		return st.red("HTTP "+strconv.Itoa(c.HTTP.Status)) + st.dim(ms)
	default:
		return st.yellow("HTTP "+strconv.Itoa(c.HTTP.Status)) + st.dim(ms)
	}
}

func table(svcs []model.Service, states map[model.ServiceID]model.ContainerState, opt TextOptions) []string {
	st := opt.Style
	rows := [][]string{{st.dim("SERVICE"), st.dim("TYPE"), st.dim("IMAGE"), st.dim("STATE"), st.dim("HEALTH"), st.dim("RESTARTS"), st.dim("PORTS")}}
	for _, s := range svcs {
		cs, ok := states[s.ID]
		state, health, restarts, ports := "?", "-", "-", "-"
		if ok {
			state = colorState(st, cs, stateText(cs, opt.Now))
			// Docker keeps the last health status after a container stops; it is stale then.
			if cs.Health != "" && cs.Running {
				health = colorHealth(st, cs.Health)
			}
			restarts = strconv.Itoa(cs.RestartCount)
			if cs.RestartCount > 0 {
				restarts = st.yellow(restarts)
			}
			ports = portsText(cs.Ports)
		}
		rows = append(rows, []string{displayName(s), typeText(s), s.Image, state, health, restarts, ports})
	}
	return columns(rows, "    ")
}

func colorState(st Style, cs model.ContainerState, text string) string {
	switch {
	case cs.Restarting, cs.OOMKilled, cs.Status == "dead":
		return st.red(text)
	case cs.Status == "paused":
		return st.yellow(text)
	case cs.Running:
		return st.green(text)
	case cs.Status == "exited" && cs.ExitCode != 0:
		return st.red(text)
	default:
		return st.dim(text)
	}
}

func colorHealth(st Style, h string) string {
	switch h {
	case "healthy":
		return st.green(h)
	case "unhealthy":
		return st.red(h)
	default:
		return st.yellow(h)
	}
}

type projectGroup struct {
	project  string
	services []model.Service
}

// groupByProject groups services by Compose project, sorted by project name,
// with standalone containers last. Services keep their input order inside a group.
func groupByProject(svcs []model.Service) []projectGroup {
	idx := map[string]int{}
	var groups []projectGroup
	for _, s := range svcs {
		i, ok := idx[s.Project]
		if !ok {
			i = len(groups)
			idx[s.Project] = i
			groups = append(groups, projectGroup{project: s.Project})
		}
		groups[i].services = append(groups[i].services, s)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i].project, groups[j].project
		if (a == "") != (b == "") {
			return b == ""
		}
		return a < b
	})
	for _, g := range groups {
		sort.SliceStable(g.services, func(i, j int) bool { return displayName(g.services[i]) < displayName(g.services[j]) })
	}
	return groups
}

// displayName is the Compose service name (with replica number) or the container name.
func displayName(s model.Service) string {
	if s.ComposeService == "" {
		return s.Name
	}
	if r, ok := s.Meta["replica"].(string); ok {
		return s.ComposeService + " #" + r
	}
	return s.ComposeService
}

// typeText marks heuristic guesses so users don't over-trust them.
func typeText(s model.Service) string {
	switch s.TypeSource {
	case model.TypeUnknown:
		return "-"
	case model.TypeFromHeuristic:
		return s.Type + "?"
	default:
		return s.Type
	}
}

func stateText(st model.ContainerState, now time.Time) string {
	switch {
	case st.Status == "paused": // Docker reports paused containers as Running
		return "paused"
	case st.Restarting:
		return "restarting"
	case st.Running:
		if st.StartedAt != nil {
			return "running " + age(now.Sub(*st.StartedAt))
		}
		return "running"
	case st.Status == "exited":
		s := fmt.Sprintf("exited (%d)", st.ExitCode)
		if st.OOMKilled {
			s += " OOMKilled"
		}
		return s
	default:
		return st.Status
	}
}

func summary(svcs []model.Service, states map[model.ServiceID]model.ContainerState) string {
	counts := map[string]int{}
	for _, s := range svcs {
		st, ok := states[s.ID]
		switch {
		case !ok:
			counts["unknown"]++
		case st.Status == "paused":
			counts["paused"]++
		case st.Restarting:
			counts["restarting"]++
		case st.Running && st.Health == "unhealthy":
			counts["unhealthy"]++
		case st.Running:
			counts["running"]++
		default:
			counts[st.Status]++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	order := map[string]int{"running": 0, "unhealthy": 1, "restarting": 2, "exited": 3}
	sort.Slice(keys, func(i, j int) bool {
		oi, iok := order[keys[i]]
		oj, jok := order[keys[j]]
		if iok != jok {
			return iok
		}
		if iok {
			return oi < oj
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%d %s", counts[k], k)
	}
	return strings.Join(parts, ", ")
}

func portsText(ports []model.PortMapping) string {
	var parts []string
	seen := map[string]bool{}
	for _, p := range ports {
		// Only published ports are useful at a glance; exposed-only ports are in the JSON.
		if p.HostPort == 0 {
			continue
		}
		s := fmt.Sprintf("%d→%d/%s", p.HostPort, p.ContainerPort, p.Protocol)
		if !seen[s] { // IPv4 and IPv6 bindings of the same port
			seen[s] = true
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func age(d time.Duration) string {
	switch {
	case d < 0:
		return ""
	case d < time.Minute:
		return fmt.Sprintf("(%ds)", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("(%dm)", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("(%dh)", int(d.Hours()))
	default:
		return fmt.Sprintf("(%dd)", int(d.Hours()/24))
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// printer accumulates the first write error.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) line(format string, args ...any) {
	if p.err != nil {
		return
	}
	_, p.err = fmt.Fprintf(p.w, format+"\n", args...)
}
