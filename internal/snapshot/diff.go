package snapshot

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/security"
)

// Side is one input of Compare.
type Side struct {
	Name   string
	Report model.Report
}

// Compare computes the semantic diff from a to b. It is pure: both reports
// are already redacted, and nothing is read but the reports.
func Compare(a, b Side) model.Diff {
	d := model.Diff{
		SchemaVersion: model.DiffSchemaVersion,
		From:          side(a),
		To:            side(b),
		Services:      []model.ServiceDiff{},
	}
	d.TargetsAdded, d.TargetsRemoved = setDiff(a.Report.Targets, b.Report.Targets)
	// Targets on one side only are listed as such; their services are not
	// listed one by one as added/removed.
	only := map[string]bool{}
	for _, t := range append(append([]string(nil), d.TargetsAdded...), d.TargetsRemoved...) {
		only[t] = true
	}
	// A target that could not be scanned on one side has no data there: its
	// services did not disappear, they were not seen. Leave it out.
	for _, s := range []Side{a, b} {
		for _, t := range unscanned(s.Report) {
			if !only[t] {
				only[t] = true
				d.Unscanned = append(d.Unscanned, model.UnscannedTarget{Target: t, Side: s.Name, Reason: targetError(s.Report, t)})
			}
		}
	}

	ia, ib := index(a.Report), index(b.Report)
	missingConfig := map[string]bool{}
	for _, id := range unionIDs(ia.services, ib.services) {
		sa, inA := ia.services[id]
		sb, inB := ib.services[id]
		switch {
		case inA && inB:
			ca, cb := ia.config[id], ib.config[id]
			if (ca == nil) != (cb == nil) {
				name := a.Name
				if ca != nil {
					name = b.Name
				}
				missingConfig[name] = true
			}
			changes := serviceChanges(sa, sb, ia, ib, id)
			if len(changes) > 0 {
				d.Services = append(d.Services, model.ServiceDiff{Service: id, Target: sb.Target, Name: sb.Name, Status: model.DiffChanged, Changes: changes})
			}
		case inB && !only[sb.Target]:
			d.Services = append(d.Services, model.ServiceDiff{Service: id, Target: sb.Target, Name: sb.Name, Status: model.DiffAdded, Changes: describe(sb, ib.config[id])})
		case inA && !only[sa.Target]:
			d.Services = append(d.Services, model.ServiceDiff{Service: id, Target: sa.Target, Name: sa.Name, Status: model.DiffRemoved, Changes: removedImage(describe(sa, ia.config[id]))})
		}
	}
	for name := range missingConfig {
		d.Notes = append(d.Notes, fmt.Sprintf("%s has no configuration data (image, env, limits, mounts) for some services; only state was compared for them", name))
	}
	sort.Strings(d.Notes)
	if hasMaskedEnv(ia) || hasMaskedEnv(ib) {
		d.Notes = append(d.Notes, "secret environment values are masked (****) in snapshots, so a changed password or token does not show as a change")
	}

	for _, t := range b.Report.Targets {
		ha, okA := ia.hosts[t]
		hb, okB := ib.hosts[t]
		if !okA || !okB {
			continue
		}
		if ch := hostChanges(ha, hb); len(ch) > 0 {
			d.Hosts = append(d.Hosts, model.HostDiff{Target: t, Changes: ch})
		}
	}

	d.FindingsNew, d.FindingsResolved = findingDiff(a.Report.Findings, b.Report.Findings, only)
	d.EdgesAdded, d.EdgesRemoved = edgeDiff(a.Report.Edges, b.Report.Edges, only)
	return d
}

// unscanned lists targets with an error and no data at all.
func unscanned(r model.Report) []string {
	data := map[string]bool{}
	for _, s := range r.Services {
		data[s.Target] = true
	}
	for _, o := range r.Observations {
		data[o.Target] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range r.Errors {
		if !data[e.Target] && !seen[e.Target] {
			seen[e.Target] = true
			out = append(out, e.Target)
		}
	}
	return out
}

func targetError(r model.Report, target string) string {
	for _, e := range r.Errors {
		if e.Target == target {
			return e.Stage + " failed: " + e.Message
		}
	}
	return ""
}

// Empty reports whether a diff found no change.
func Empty(d model.Diff) bool {
	return len(d.TargetsAdded)+len(d.TargetsRemoved)+len(d.Services)+len(d.Hosts)+
		len(d.FindingsNew)+len(d.FindingsResolved)+len(d.EdgesAdded)+len(d.EdgesRemoved) == 0
}

func side(s Side) model.DiffSide {
	return model.DiffSide{Name: s.Name, CreatedAt: s.Report.GeneratedAt, Workspace: s.Report.Workspace, Targets: s.Report.Targets}
}

type indexed struct {
	services map[model.ServiceID]model.Service
	state    map[model.ServiceID]*model.ContainerState
	config   map[model.ServiceID]*model.ContainerConfig
	network  map[model.ServiceID]*model.ContainerNetwork
	hosts    map[string]*model.HostFacts
}

func index(r model.Report) indexed {
	ix := indexed{
		services: map[model.ServiceID]model.Service{},
		state:    map[model.ServiceID]*model.ContainerState{},
		config:   map[model.ServiceID]*model.ContainerConfig{},
		network:  map[model.ServiceID]*model.ContainerNetwork{},
		hosts:    map[string]*model.HostFacts{},
	}
	for _, s := range r.Services {
		ix.services[s.ID] = s
	}
	for _, o := range r.Observations {
		switch o.Kind {
		case model.ObsContainerState:
			var v model.ContainerState
			if o.Decode(&v) == nil {
				ix.state[o.Service] = &v
			}
		case model.ObsContainerConfig:
			var v model.ContainerConfig
			if o.Decode(&v) == nil {
				ix.config[o.Service] = &v
			}
		case model.ObsContainerNetwork:
			var v model.ContainerNetwork
			if o.Decode(&v) == nil {
				ix.network[o.Service] = &v
			}
		case model.ObsHostFacts:
			var v model.HostFacts
			if o.Decode(&v) == nil {
				ix.hosts[o.Target] = &v
			}
		}
	}
	return ix
}

func hasMaskedEnv(ix indexed) bool {
	for _, c := range ix.config {
		for _, v := range c.Env {
			if v == security.Mask {
				return true
			}
		}
	}
	return false
}

func unionIDs(a, b map[model.ServiceID]model.Service) []model.ServiceID {
	seen := map[model.ServiceID]bool{}
	var ids []model.ServiceID
	for id := range a {
		seen[id] = true
		ids = append(ids, id)
	}
	for id := range b {
		if !seen[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// describe gives the image of an added or removed service.
func describe(s model.Service, c *model.ContainerConfig) []model.Change {
	img := s.Image
	if c != nil && c.Image != "" {
		img = c.Image
	}
	if img == "" {
		return nil
	}
	return []model.Change{{Field: "image", To: img}}
}

func removedImage(ch []model.Change) []model.Change {
	for i := range ch {
		ch[i].From, ch[i].To = ch[i].To, ""
	}
	return ch
}

func serviceChanges(sa, sb model.Service, ia, ib indexed, id model.ServiceID) []model.Change {
	var ch changes
	ca, cb := ia.config[id], ib.config[id]
	if ca != nil && cb != nil {
		configChanges(&ch, ca, cb)
	} else if sa.Image != sb.Image {
		ch.add("image", sa.Image, sb.Image, "")
	}
	if a, b := ia.state[id], ib.state[id]; a != nil && b != nil {
		stateChanges(&ch, a, b)
	}
	if a, b := ia.network[id], ib.network[id]; a != nil && b != nil {
		networkChanges(&ch, a, b)
	}
	return ch.list
}

type changes struct{ list []model.Change }

func (c *changes) add(field, from, to, note string) {
	if from == to {
		return
	}
	c.list = append(c.list, model.Change{Field: field, From: from, To: to, Note: note})
}

func configChanges(ch *changes, a, b *model.ContainerConfig) {
	ch.add("image", a.Image, b.Image, "")
	if a.Image == b.Image && a.ImageID != b.ImageID && a.ImageID != "" && b.ImageID != "" {
		ch.add("image_id", shortID(a.ImageID), shortID(b.ImageID), "same tag, different image (re-pushed or rebuilt)")
	}
	ch.add("entrypoint", strings.Join(a.Entrypoint, " "), strings.Join(b.Entrypoint, " "), "")
	ch.add("cmd", strings.Join(a.Cmd, " "), strings.Join(b.Cmd, " "), "")
	ch.add("user", a.User, b.User, "")
	for _, k := range keys(a.Env, b.Env) {
		va, inA := a.Env[k]
		vb, inB := b.Env[k]
		switch {
		case inA && inB && va == security.Mask && vb == security.Mask:
			// Masked on both sides: cannot tell (see Notes).
		case inA && inB:
			ch.add("env."+k, va, vb, "")
		case inB:
			ch.list = append(ch.list, model.Change{Field: "env." + k, To: orSet(vb), Note: "added"})
		default:
			ch.list = append(ch.list, model.Change{Field: "env." + k, From: orSet(va), Note: "removed"})
		}
	}
	ch.add("memory_limit", bytesOrUnlimited(a.MemoryLimitBytes), bytesOrUnlimited(b.MemoryLimitBytes), ratio(a.MemoryLimitBytes, b.MemoryLimitBytes))
	ch.add("memory_reservation", bytesOrNone(a.MemoryReservationBytes), bytesOrNone(b.MemoryReservationBytes), "")
	ch.add("cpu_limit", cpus(a.CPULimit), cpus(b.CPULimit), "")
	ch.add("cpu_shares", intOrNone(a.CPUShares), intOrNone(b.CPUShares), "")
	ch.add("pids_limit", intOrNone(a.PidsLimit), intOrNone(b.PidsLimit), "")
	ch.add("privileged", strconv.FormatBool(a.Privileged), strconv.FormatBool(b.Privileged), "")

	ja, jb := a.JVM, b.JVM
	if ja == nil {
		ja = &model.JVMSettings{}
	}
	if jb == nil {
		jb = &model.JVMSettings{}
	}
	ch.add("jvm.max_heap", bytesOrNone(ja.MaxHeapBytes), bytesOrNone(jb.MaxHeapBytes), ratio(ja.MaxHeapBytes, jb.MaxHeapBytes))
	ch.add("jvm.max_ram_percentage", pctOrNone(ja.MaxRAMPercentage), pctOrNone(jb.MaxRAMPercentage), "")

	ma, mb := map[string]model.Mount{}, map[string]model.Mount{}
	for _, m := range a.Mounts {
		ma[m.Destination] = m
	}
	for _, m := range b.Mounts {
		mb[m.Destination] = m
	}
	for _, dst := range keys(ma, mb) {
		x, inA := ma[dst]
		y, inB := mb[dst]
		switch {
		case inA && inB:
			ch.add("mount "+dst, mount(x), mount(y), "")
		case inB:
			ch.list = append(ch.list, model.Change{Field: "mount " + dst, To: mount(y), Note: "added"})
		default:
			ch.list = append(ch.list, model.Change{Field: "mount " + dst, From: mount(x), Note: "removed"})
		}
	}
	ch.add("healthcheck", healthcheck(a.Healthcheck), healthcheck(b.Healthcheck), "")
}

func stateChanges(ch *changes, a, b *model.ContainerState) {
	ch.add("status", a.Status, b.Status, "")
	ch.add("health", a.Health, b.Health, "")
	if b.RestartCount != a.RestartCount {
		note := ""
		if b.RestartCount > a.RestartCount {
			note = fmt.Sprintf("+%d restarts", b.RestartCount-a.RestartCount)
		} else {
			note = "counter reset (container recreated)"
		}
		ch.add("restart_count", strconv.Itoa(a.RestartCount), strconv.Itoa(b.RestartCount), note)
	}
	ch.add("restart_policy", a.RestartPolicy, b.RestartPolicy, "")
	if !a.OOMKilled && b.OOMKilled {
		ch.add("oom_killed", "false", "true", "killed for running out of memory")
	}
	if !b.Running && (a.Running || a.ExitCode != b.ExitCode) {
		ch.add("exit_code", exit(a), exit(b), "")
	}
	pa, pb := map[string]bool{}, map[string]bool{}
	for _, p := range a.Ports {
		pa[port(p)] = true
	}
	for _, p := range b.Ports {
		pb[port(p)] = true
	}
	for _, p := range keys(pa, pb) {
		switch {
		case pa[p] && !pb[p]:
			ch.list = append(ch.list, model.Change{Field: "port", From: p, Note: "removed"})
		case pb[p] && !pa[p]:
			ch.list = append(ch.list, model.Change{Field: "port", To: p, Note: "added"})
		}
	}
}

func networkChanges(ch *changes, a, b *model.ContainerNetwork) {
	ch.add("network_mode", a.Mode, b.Mode, "")
	na, nb := map[string]bool{}, map[string]bool{}
	for _, n := range a.Networks {
		na[n.Name] = true
	}
	for _, n := range b.Networks {
		nb[n.Name] = true
	}
	for _, n := range keys(na, nb) {
		switch {
		case na[n] && !nb[n]:
			ch.list = append(ch.list, model.Change{Field: "network", From: n, Note: "removed"})
		case nb[n] && !na[n]:
			ch.list = append(ch.list, model.Change{Field: "network", To: n, Note: "added"})
		}
	}
}

// diskStep is the smallest change in disk use (percentage points) worth
// reporting; disks fill all the time.
const diskStep = 5

func hostChanges(a, b *model.HostFacts) []model.Change {
	var ch changes
	ch.add("os", a.OS, b.OS, "")
	ch.add("kernel", a.Kernel, b.Kernel, "")
	ch.add("cpus", intOrNone(int64(a.CPUs)), intOrNone(int64(b.CPUs)), "")
	if a.Memory != nil && b.Memory != nil {
		ch.add("memory_total", bytesOrNone(clamp(a.Memory.TotalBytes)), bytesOrNone(clamp(b.Memory.TotalBytes)), "")
	}
	fa, fb := map[string]model.Filesystem{}, map[string]model.Filesystem{}
	for _, f := range a.Filesystems {
		fa[f.Mount] = f
	}
	for _, f := range b.Filesystems {
		fb[f.Mount] = f
	}
	for _, m := range keys(fa, fb) {
		x, inA := fa[m]
		y, inB := fb[m]
		switch {
		case inA && inB:
			if math.Abs(y.UsePercent-x.UsePercent) >= diskStep {
				ch.add("disk "+m, pct(x.UsePercent), pct(y.UsePercent), "")
			}
			if math.Abs(y.InodeUsePct-x.InodeUsePct) >= diskStep {
				ch.add("inodes "+m, pct(x.InodeUsePct), pct(y.InodeUsePct), "")
			}
		case inB:
			ch.list = append(ch.list, model.Change{Field: "filesystem", To: m, Note: "added"})
		default:
			ch.list = append(ch.list, model.Change{Field: "filesystem", From: m, Note: "removed"})
		}
	}
	ua, ub := map[string]bool{}, map[string]bool{}
	for _, u := range a.FailedUnits {
		ua[u.Name] = true
	}
	for _, u := range b.FailedUnits {
		ub[u.Name] = true
	}
	for _, u := range keys(ua, ub) {
		switch {
		case ub[u] && !ua[u]:
			ch.list = append(ch.list, model.Change{Field: "failed_unit", To: u, Note: "now failed"})
		case ua[u] && !ub[u]:
			ch.list = append(ch.list, model.Change{Field: "failed_unit", From: u, Note: "no longer failed"})
		}
	}
	la, lb := map[string]bool{}, map[string]bool{}
	for _, l := range a.Listeners {
		la[listener(l)] = true
	}
	for _, l := range b.Listeners {
		lb[listener(l)] = true
	}
	for _, l := range keys(la, lb) {
		switch {
		case lb[l] && !la[l]:
			ch.list = append(ch.list, model.Change{Field: "listener", To: l, Note: "added"})
		case la[l] && !lb[l]:
			ch.list = append(ch.list, model.Change{Field: "listener", From: l, Note: "removed"})
		}
	}
	return ch.list
}

func findingKey(f model.Finding) string {
	ids := make([]string, len(f.Services))
	for i, s := range f.Services {
		ids[i] = string(s)
	}
	sort.Strings(ids)
	return f.RuleID + "|" + strings.Join(ids, ",")
}

func findingDiff(a, b []model.Finding, only map[string]bool) (added, resolved []model.FindingRef) {
	ka, kb := map[string]bool{}, map[string]bool{}
	for _, f := range a {
		ka[findingKey(f)] = true
	}
	for _, f := range b {
		kb[findingKey(f)] = true
	}
	ref := func(f model.Finding) model.FindingRef {
		return model.FindingRef{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, Services: f.Services}
	}
	for _, f := range b {
		if !ka[findingKey(f)] && !onTarget(f.Services, only) {
			added = append(added, ref(f))
		}
	}
	for _, f := range a {
		if !kb[findingKey(f)] && !onTarget(f.Services, only) {
			resolved = append(resolved, ref(f))
		}
	}
	return added, resolved
}

func edgeDiff(a, b []model.Edge, only map[string]bool) (added, removed []model.EdgeRef) {
	key := func(e model.Edge) string { return string(e.From) + ">" + string(e.To) }
	ka, kb := map[string]bool{}, map[string]bool{}
	for _, e := range a {
		ka[key(e)] = true
	}
	for _, e := range b {
		kb[key(e)] = true
	}
	ref := func(e model.Edge) model.EdgeRef {
		return model.EdgeRef{From: e.From, To: e.To, Source: e.Source, Confidence: e.Confidence}
	}
	seen := map[string]bool{}
	for _, e := range b {
		if k := key(e); !ka[k] && !seen[k] && !onTarget([]model.ServiceID{e.From, e.To}, only) {
			seen[k] = true
			added = append(added, ref(e))
		}
	}
	for _, e := range a {
		if k := key(e); !kb[k] && !seen[k] && !onTarget([]model.ServiceID{e.From, e.To}, only) {
			seen[k] = true
			removed = append(removed, ref(e))
		}
	}
	return added, removed
}

// onTarget reports whether any service belongs to a target present on one side only.
func onTarget(ids []model.ServiceID, only map[string]bool) bool {
	for _, id := range ids {
		t, _, _ := strings.Cut(string(id), "/")
		if only[t] {
			return true
		}
	}
	return false
}

func setDiff(a, b []string) (added, removed []string) {
	ia, ib := map[string]bool{}, map[string]bool{}
	for _, x := range a {
		ia[x] = true
	}
	for _, x := range b {
		ib[x] = true
		if !ia[x] {
			added = append(added, x)
		}
	}
	for _, x := range a {
		if !ib[x] {
			removed = append(removed, x)
		}
	}
	return added, removed
}

func keys[V any](a, b map[string]V) []string {
	seen := map[string]bool{}
	var out []string
	for k := range a {
		seen[k] = true
		out = append(out, k)
	}
	for k := range b {
		if !seen[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func orSet(v string) string {
	if v == "" {
		return `""`
	}
	return v
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

// ratio describes a limit change as halved/doubled or a percentage.
func ratio(a, b int64) string {
	if a <= 0 || b <= 0 || a == b {
		return ""
	}
	r := float64(b) / float64(a)
	switch {
	case math.Abs(r-0.5) < 0.01:
		return "halved"
	case math.Abs(r-2) < 0.01:
		return "doubled"
	case r < 1:
		return fmt.Sprintf("%.0f%% lower", (1-r)*100)
	default:
		return fmt.Sprintf("%.0f%% higher", (r-1)*100)
	}
}

// Bytes formats a size in binary units: 512 MiB, 1.5 GiB.
func Bytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	v := float64(n) / float64(div)
	s := strconv.FormatFloat(v, 'f', 1, 64)
	s = strings.TrimSuffix(s, ".0")
	return s + " " + string("KMGTP"[exp]) + "iB"
}

func bytesOrUnlimited(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	return Bytes(n)
}

func bytesOrNone(n int64) string {
	if n <= 0 {
		return ""
	}
	return Bytes(n)
}

func cpus(v float64) string {
	if v <= 0 {
		return "unlimited"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func intOrNone(n int64) string {
	if n <= 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func pct(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) + "%" }

func pctOrNone(v float64) string {
	if v <= 0 {
		return ""
	}
	return strconv.FormatFloat(v, 'f', -1, 64) + "%"
}

func mount(m model.Mount) string {
	s := m.Type + " " + m.Source
	if m.ReadOnly {
		s += " (ro)"
	}
	return strings.TrimSpace(s)
}

func healthcheck(h *model.HealthcheckConfig) string {
	if h == nil {
		return ""
	}
	s := strings.Join(h.Test, " ")
	var opts []string
	if h.IntervalSeconds > 0 {
		opts = append(opts, "every "+strconv.FormatFloat(h.IntervalSeconds, 'f', -1, 64)+"s")
	}
	if h.TimeoutSeconds > 0 {
		opts = append(opts, "timeout "+strconv.FormatFloat(h.TimeoutSeconds, 'f', -1, 64)+"s")
	}
	if h.Retries > 0 {
		opts = append(opts, fmt.Sprintf("%d retries", h.Retries))
	}
	if h.StartSeconds > 0 {
		opts = append(opts, "start "+strconv.FormatFloat(h.StartSeconds, 'f', -1, 64)+"s")
	}
	if len(opts) > 0 {
		s += " (" + strings.Join(opts, ", ") + ")"
	}
	return s
}

func exit(s *model.ContainerState) string {
	if s.Running {
		return "running"
	}
	return strconv.Itoa(s.ExitCode)
}

func port(p model.PortMapping) string {
	s := fmt.Sprintf("%d/%s", p.ContainerPort, p.Protocol)
	if p.HostPort != 0 {
		host := p.HostIP
		if host == "" {
			host = "0.0.0.0"
		}
		s = fmt.Sprintf("%s:%d→%s", host, p.HostPort, s)
	}
	return s
}

func listener(l model.Listener) string {
	s := net.JoinHostPort(l.Address, strconv.Itoa(l.Port))
	if l.Process != "" {
		s += " (" + l.Process + ")"
	}
	return s
}

func clamp(n uint64) int64 {
	if n > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(n)
}
