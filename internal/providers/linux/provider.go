// Package linux collects host facts from Linux targets: CPU and load, memory
// and pressure, filesystems and inodes, listening ports, failed systemd units
// and error-level journal entries. Everything runs through allowlisted,
// read-only commands (connection.Executor).
package linux

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Name is the provider name.
const Name = "linux"

// JournalLimit caps journal entries per scan.
const JournalLimit = 200

// Provider is the linux provider.
type Provider struct {
	now func() time.Time

	mu    sync.Mutex
	hosts map[string]*hostInfo // by target, for one engine run
}

type hostInfo struct {
	kernel, arch string
	units        []model.SystemdUnit // nil: systemd not queried
	unitsGap     *model.CapabilityGap
}

var (
	_ discovery.Provider   = (*Provider)(nil)
	_ discovery.Discoverer = (*Provider)(nil)
	_ discovery.Collector  = (*Provider)(nil)
)

// New returns a linux provider.
func New(now func() time.Time) *Provider {
	if now == nil {
		now = time.Now
	}
	return &Provider{now: now, hosts: map[string]*hostInfo{}}
}

// Name implements discovery.Provider.
func (p *Provider) Name() string { return Name }

// HostServiceID is the ID of the host service of a target.
func HostServiceID(target string) model.ServiceID {
	return model.ServiceID(target + "/" + string(model.KindHost) + "/" + target)
}

func gap(t model.Target, check, reason string) model.CapabilityGap {
	return model.CapabilityGap{Target: t.Name, Provider: Name, Check: check, Reason: reason}
}

// Applies runs `uname` and applies to Linux targets only. Other systems (the
// Mac StackDoctor runs on, for a local target) are skipped silently.
func (p *Provider) Applies(ctx context.Context, t model.Target, c connection.Conn) (bool, []model.CapabilityGap, error) {
	res, err := c.Run(ctx, connection.CmdUname)
	if err != nil {
		if errors.Is(err, connection.ErrCommandNotFound) {
			return false, nil, nil
		}
		return false, []model.CapabilityGap{gap(t, "host", fmt.Sprintf("cannot run commands on the target: %v", err))}, nil
	}
	if res.ExitCode != 0 || !strings.HasPrefix(string(res.Stdout), "Linux ") {
		return false, nil, nil
	}
	kernel, arch, err := parseUname(res.Stdout)
	if err != nil {
		return false, []model.CapabilityGap{gap(t, "host", err.Error())}, nil
	}
	p.mu.Lock()
	p.hosts[t.Name] = &hostInfo{kernel: kernel, arch: arch}
	p.mu.Unlock()
	return true, nil, nil
}

func (p *Provider) host(t model.Target) *hostInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.hosts[t.Name]
	if !ok {
		h = &hostInfo{}
		p.hosts[t.Name] = h
	}
	return h
}

// Discover returns the host itself and every failed systemd unit. Healthy
// units are not listed: on a typical server they are dozens of system
// services that say nothing about an incident.
func (p *Provider) Discover(ctx context.Context, t model.Target, c connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	h := p.host(t)
	svcs := []model.Service{{
		ID: HostServiceID(t.Name), Target: t.Name, Name: t.Name, Kind: model.KindHost,
		Type: "linux", TypeSource: model.TypeFromHeuristic,
		Meta: map[string]any{"kernel": h.kernel, "arch": h.arch},
	}}
	var gaps []model.CapabilityGap

	res, err := c.Run(ctx, connection.CmdUnitsFailed)
	switch {
	case errors.Is(err, connection.ErrCommandNotFound):
		g := gap(t, "systemd", "systemctl not found: the host does not use systemd, so unit failures are not checked")
		h.unitsGap = &g
	case err != nil:
		g := gap(t, "systemd", fmt.Sprintf("systemctl failed: %v", err))
		h.unitsGap = &g
	case res.ExitCode != 0 && len(res.Stdout) == 0:
		g := gap(t, "systemd", "systemctl failed: "+firstLine(res.Stderr, "exit status "+strconv.Itoa(res.ExitCode)))
		h.unitsGap = &g
	default:
		h.units = parseUnits(res.Stdout)
	}
	if h.unitsGap != nil {
		gaps = append(gaps, *h.unitsGap)
	}
	for _, u := range h.units {
		svcs = append(svcs, unitService(t.Name, u))
	}
	return svcs, gaps, nil
}

// UnitServiceID is the service ID of a systemd unit. Characters a service name
// may not hold (e.g. "@" in template instances) become "-"; the real name is
// in Meta["unit"].
func UnitServiceID(target, unit string) model.ServiceID {
	return model.ServiceID(target + "/" + string(model.KindSystemd) + "/" + unitName(unit))
}

func unitName(unit string) string {
	var b strings.Builder
	for _, r := range unit {
		if r < 128 && (r == '.' || r == '_' || r == '-' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9')) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.TrimLeft(b.String(), "._-")
	if len(s) > 128 {
		s = s[:128]
	}
	if s == "" {
		s = "unit"
	}
	return s
}

func unitService(target string, u model.SystemdUnit) model.Service {
	base := u.Name
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if i := strings.Index(base, "@"); i > 0 {
		base = base[:i]
	}
	typ, src := discovery.Classify(base, nil)
	if src != model.TypeUnknown {
		src = model.TypeFromHeuristic
	}
	return model.Service{
		ID: UnitServiceID(target, u.Name), Target: target, Name: unitName(u.Name), Kind: model.KindSystemd,
		Type: typ, TypeSource: src,
		Meta: map[string]any{"unit": u.Name, "description": u.Description, "active": u.Active, "sub": u.Sub},
	}
}

func firstLine(b []byte, fallback string) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return fallback
	}
	return s
}

// Collect gathers host facts and the journal. Every command failure becomes a
// capability gap; the rest of the facts are still reported.
func (p *Provider) Collect(ctx context.Context, t model.Target, c connection.Conn, _ []model.Service, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	h := p.host(t)
	now := p.now()
	facts := model.HostFacts{Kernel: h.kernel, Arch: h.arch, FailedUnits: h.units}

	type job struct {
		id    connection.CommandID
		check string
		args  []string
		res   connection.Result
		err   error
	}
	window := int(opt.Window / time.Second)
	if window < 1 {
		window = 1800
	}
	jobs := []*job{
		{id: connection.CmdOSRelease, check: "os"},
		{id: connection.CmdNproc, check: "cpu"},
		{id: connection.CmdUptime, check: "uptime"},
		{id: connection.CmdLoadavg, check: "load"},
		{id: connection.CmdMeminfo, check: "memory"},
		{id: connection.CmdPressure, check: "pressure"},
		{id: connection.CmdDf, check: "disk"},
		{id: connection.CmdDfInodes, check: "inodes"},
		{id: connection.CmdSSListen, check: "listeners"},
		{id: connection.CmdJournalErrors, check: "journal", args: []string{strconv.Itoa(window), strconv.Itoa(JournalLimit)}},
	}
	// Each command is one SSH session; sshd allows 10 per connection by
	// default, and the Docker provider may hold some at the same time.
	sem := make(chan struct{}, max(1, min(opt.Concurrency, 3)))
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			j.res, j.err = c.Run(ctx, j.id, j.args...)
		}()
	}
	wg.Wait()

	var gaps []model.CapabilityGap
	// ok reports whether the command produced output worth parsing; if not,
	// it records why.
	ok := func(j *job, missing string) bool {
		switch {
		case errors.Is(j.err, connection.ErrCommandNotFound):
			gaps = append(gaps, gap(t, j.check, missing))
		case j.err != nil:
			gaps = append(gaps, gap(t, j.check, j.err.Error()))
		case len(j.res.Stdout) == 0:
			gaps = append(gaps, gap(t, j.check, firstLine(j.res.Stderr, "no output, exit status "+strconv.Itoa(j.res.ExitCode))))
		default:
			return true
		}
		return false
	}
	byID := map[connection.CommandID]*job{}
	for _, j := range jobs {
		byID[j.id] = j
	}

	if j := byID[connection.CmdOSRelease]; ok(j, "/etc/os-release is missing") {
		facts.OS = parseOSRelease(j.res.Stdout)
	}
	if j := byID[connection.CmdNproc]; ok(j, "nproc not found; CPU count unknown, so load is not judged") {
		if n, err := parseNproc(j.res.Stdout); err == nil {
			facts.CPUs = n
		} else {
			gaps = append(gaps, gap(t, j.check, err.Error()))
		}
	}
	if j := byID[connection.CmdUptime]; ok(j, "cat not found") {
		if up, err := parseUptime(j.res.Stdout); err == nil {
			facts.UptimeSeconds = up
		}
	}
	if j := byID[connection.CmdLoadavg]; ok(j, "cat not found") {
		if l, err := parseLoadavg(j.res.Stdout); err == nil {
			facts.Load = l
		} else {
			gaps = append(gaps, gap(t, j.check, err.Error()))
		}
	}
	if j := byID[connection.CmdMeminfo]; ok(j, "cat not found") {
		if m, err := parseMeminfo(j.res.Stdout); err == nil {
			facts.Memory = m
		} else {
			gaps = append(gaps, gap(t, j.check, err.Error()))
		}
	}
	if j := byID[connection.CmdPressure]; j.err == nil {
		facts.Pressure = parsePressure(j.res.Stdout)
		if facts.Pressure == nil {
			gaps = append(gaps, gap(t, j.check, "pressure stall information (/proc/pressure) is not available: kernel older than 4.20 or PSI disabled; memory pressure is judged from available memory only"))
		}
	} else {
		ok(j, "grep not found")
	}
	if j := byID[connection.CmdDf]; ok(j, "df not found") {
		facts.Filesystems = parseDf(j.res.Stdout)
		if len(facts.Filesystems) == 0 {
			gaps = append(gaps, gap(t, j.check, "df output had no usable filesystems (busybox df without -T is not supported yet)"))
		} else if ij := byID[connection.CmdDfInodes]; ok(ij, "df not found") {
			mergeInodes(facts.Filesystems, ij.res.Stdout)
		}
	}
	if j := byID[connection.CmdSSListen]; ok(j, "ss (iproute2) not found; listening ports are not listed") {
		facts.Listeners = parseSS(j.res.Stdout)
		if len(facts.Listeners) > 0 && facts.Listeners[0].Process == "" && j.res.ExitCode == 0 {
			// Without root, ss shows no process for other users' sockets.
			anyProc := false
			for _, l := range facts.Listeners {
				anyProc = anyProc || l.Process != ""
			}
			if !anyProc {
				gaps = append(gaps, gap(t, j.check, "process names of listening sockets need root; ports are listed without them"))
			}
		}
	}

	var obs []model.Observation
	o, err := model.NewObservation(t.Name, Name, model.ObsHostFacts, HostServiceID(t.Name), now, facts)
	if err != nil {
		return nil, gaps, err
	}
	obs = append(obs, o)

	j := byID[connection.CmdJournalErrors]
	switch {
	case errors.Is(j.err, connection.ErrCommandNotFound):
		gaps = append(gaps, gap(t, "journal", "journalctl not found; journal errors are not checked"))
	case j.err != nil:
		gaps = append(gaps, gap(t, "journal", j.err.Error()))
	case j.res.ExitCode != 0 && len(j.res.Stdout) == 0 && !journalEmpty(j.res.Stderr):
		gaps = append(gaps, gap(t, "journal", "journalctl failed: "+firstLine(j.res.Stderr, "exit status "+strconv.Itoa(j.res.ExitCode))))
	default:
		jr := model.HostJournal{Since: now.Add(-time.Duration(window) * time.Second), Limit: JournalLimit, Entries: parseJournal(j.res.Stdout)}
		jr.Truncated = len(jr.Entries) >= JournalLimit
		if journalPartial(j.res.Stderr) {
			jr.Partial = true
			gaps = append(gaps, gap(t, "journal", "the SSH user can only read its own journal entries; add it to the systemd-journal (or adm) group to see system errors"))
		}
		o, err := model.NewObservation(t.Name, Name, model.ObsHostJournal, HostServiceID(t.Name), now, jr)
		if err != nil {
			return nil, gaps, err
		}
		obs = append(obs, o)
	}
	return obs, gaps, nil
}

func journalPartial(stderr []byte) bool {
	s := string(stderr)
	return strings.Contains(s, "not seeing messages from other users") || strings.Contains(s, "No journal files were opened due to insufficient permissions")
}

func journalEmpty(stderr []byte) bool { return strings.Contains(string(stderr), "No entries") }
