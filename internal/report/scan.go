package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// JSON writes the report as indented JSON (the public schema).
func JSON(w io.Writer, r model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// ScanText writes a human-readable scan summary.
func ScanText(w io.Writer, r model.Report, now time.Time) error {
	p := &printer{w: w}
	states := map[model.ServiceID]model.ContainerState{}
	engines := map[string]model.DockerEngine{}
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

	for i, target := range r.Targets {
		if i > 0 {
			p.line("")
		}
		p.line("Target: %s", target)
		for _, e := range r.Errors {
			if e.Target == target {
				p.line("  ✗ %s failed: %s", e.Stage, e.Message)
			}
		}
		if en, ok := engines[target]; ok {
			p.line("  ✓ Docker environment detected")
			if en.Context != "" {
				p.line("    Context:       %s", en.Context)
			}
			p.line("    Connected via: %s", en.Host)
			engine := "Docker " + en.Version
			if en.Platform != "" {
				engine += " · " + en.Platform
			}
			p.line("    Engine:        %s (API %s, %s/%s)", engine, en.APIVersion, en.OS, en.Arch)
		}

		var svcs []model.Service
		for _, s := range r.Services {
			if s.Target == target {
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
				p.line("  Standalone containers (%d)", len(g.services))
			} else {
				p.line("  Compose project: %s (%s)", g.project, plural(len(g.services), "container"))
			}
			if p.err != nil {
				return p.err
			}
			if err := table(w, g.services, states, now); err != nil {
				return err
			}
		}
	}

	if len(r.Gaps) > 0 {
		p.line("")
		p.line("Not checked:")
		for _, g := range r.Gaps {
			p.line("  - [%s/%s] %s: %s", g.Target, g.Provider, g.Check, g.Reason)
		}
	}
	return p.err
}

func table(w io.Writer, svcs []model.Service, states map[model.ServiceID]model.ContainerState, now time.Time) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "    SERVICE\tTYPE\tIMAGE\tSTATE\tHEALTH\tRESTARTS\tPORTS")
	for _, s := range svcs {
		st, ok := states[s.ID]
		state, health, restarts, ports := "?", "-", "-", "-"
		if ok {
			state = stateText(st, now)
			// Docker keeps the last health status after a container stops; it is stale then.
			if st.Health != "" && st.Running {
				health = st.Health
			}
			restarts = strconv.Itoa(st.RestartCount)
			ports = portsText(st.Ports)
		}
		fmt.Fprintf(tw, "    %s\t%s\t%s\t%s\t%s\t%s\t%s\n", displayName(s), typeText(s), s.Image, state, health, restarts, ports)
	}
	return tw.Flush()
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
