package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/nginx"
)

// Name is the provider name.
const Name = "docker"

// maxProbeOutput truncates health probe output kept in observations.
const maxProbeOutput = 512

// Docker Compose labels.
const (
	labelComposeProject = "com.docker.compose.project"
	labelComposeService = "com.docker.compose.service"
	labelComposeNumber  = "com.docker.compose.container-number"
)

// exposedLabelPrefixes are the only container labels copied into the model.
// Arbitrary labels may contain secrets; full label support waits for redaction (M1.9).
var exposedLabelPrefixes = []string{"com.docker.compose.", "causewalk."}

// Provider discovers containers through the Docker Engine API.
type Provider struct {
	env connection.DockerEnv
	now func() time.Time

	mu      sync.Mutex
	clients map[string]*session // by target name, for one engine run
}

type session struct {
	conn     connection.Conn // the connection the client dials through
	client   *Client
	endpoint connection.DockerEndpoint
	via      func() string // nil for local daemons
}

// NotRunningError means a container whose logs were to be followed is not
// running: dockerd would end the stream at once.
type NotRunningError struct {
	Name   string
	Status string // "exited, exit code 1", "restarting, exit code 137", …
}

func (e *NotRunningError) Error() string {
	return fmt.Sprintf("%s is not running (%s)", e.Name, e.Status)
}

// RemoteSocket is where the daemon listens on an SSH target. If it is not
// there (rootless Docker, custom DOCKER_HOST), the SSH dialer falls back to
// `docker system dial-stdio`, which finds the daemon the way the target's own
// docker CLI does.
const RemoteSocket = "/var/run/docker.sock"

// sshDockerDialer is implemented by connection.SSH.
type sshDockerDialer interface {
	DockerDialer(path string) *connection.DockerDialer
}

var (
	_ discovery.Provider    = (*Provider)(nil)
	_ discovery.Discoverer  = (*Provider)(nil)
	_ discovery.Collector   = (*Provider)(nil)
	_ discovery.LogFollower = (*Provider)(nil)
)

// New returns a Docker provider resolving endpoints from env.
func New(env connection.DockerEnv, now func() time.Time) *Provider {
	if now == nil {
		now = time.Now
	}
	return &Provider{env: env, now: now, clients: map[string]*session{}}
}

// Name implements discovery.Provider.
func (p *Provider) Name() string { return Name }

// Close releases all clients.
func (p *Provider) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, s := range p.clients {
		s.client.Close()
		delete(p.clients, k)
	}
}

// Applies resolves the Docker endpoint for the target and pings the daemon.
func (p *Provider) Applies(ctx context.Context, t model.Target, c connection.Conn) (bool, []model.CapabilityGap, error) {
	_, err := p.session(ctx, t, c)
	if err != nil {
		return false, nil, err
	}
	return true, nil, nil
}

func (p *Provider) session(ctx context.Context, t model.Target, c connection.Conn) (*session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.clients[t.Name]; ok {
		if sameConn(s.conn, c) {
			return s, nil
		}
		// A new connection to the target (a rescan, or the TUI following
		// logs): the old client dials through a connection that may be closed.
		s.client.Close()
		delete(p.clients, t.Name)
	}

	var (
		ep     connection.DockerEndpoint
		dialer connection.Dialer = c
		via    func() string
		err    error
	)
	if t.Connection.Type == model.ConnSSH {
		ep = connection.DockerEndpoint{Host: "unix://" + RemoteSocket, Source: "default socket on the SSH target"}
		if sd, ok := c.(sshDockerDialer); ok {
			dd := sd.DockerDialer(RemoteSocket)
			dialer, via = dd, dd.Via
		}
	} else {
		var override string
		if t.Connection.Type == model.ConnDockerContext {
			override = t.Connection.Context
		}
		ep, err = connection.ResolveDockerEndpoint(p.env, override)
		if err != nil {
			return nil, err
		}
	}
	client, err := NewClient(dialer, ep)
	if err != nil {
		return nil, err
	}
	if err := client.Ping(ctx); err != nil {
		client.Close()
		return nil, explain(err, ep, via)
	}
	s := &session{conn: c, client: client, endpoint: ep, via: via}
	p.clients[t.Name] = s
	return s, nil
}

// sameConn reports whether a and b are the same connection. Connections are
// pointers in practice; a non-comparable one counts as new instead of panicking.
func sameConn(a, b connection.Conn) bool {
	if a == nil || b == nil || !reflect.TypeOf(a).Comparable() || !reflect.TypeOf(b).Comparable() {
		return false
	}
	return a == b
}

// explain turns a connection error into an actionable message.
func explain(err error, ep connection.DockerEndpoint, via func() string) error {
	where := ep.Host
	if ep.Context != "" {
		where = fmt.Sprintf("%s (context %q, from %s)", ep.Host, ep.Context, ep.Source)
	}
	if via != nil {
		where = ep.Host + " on " + via()
	}
	switch {
	case errors.Is(err, ErrDaemonUnreachable):
		return fmt.Errorf("cannot connect to the Docker daemon at %s: is Docker running? %w", where, err)
	case errors.Is(err, ErrPermissionDenied) && via != nil:
		return fmt.Errorf("no permission to use the Docker socket at %s: add the SSH user to the docker group on the target (read access to the socket is enough for Causewalk, but Docker has no read-only group): %w", where, err)
	case errors.Is(err, ErrPermissionDenied):
		return fmt.Errorf("no permission to use the Docker socket at %s (on Linux, add your user to the docker group): %w", where, err)
	default:
		return fmt.Errorf("docker daemon at %s: %w", where, err)
	}
}

// FollowLogs implements discovery.LogFollower for containers. It follows the
// container by name, so a container recreated under the same name (compose up)
// is found on the next follow.
func (p *Provider) FollowLogs(ctx context.Context, t model.Target, c connection.Conn, svc model.Service, emit func(model.LogLine)) error {
	if svc.Kind != model.KindContainer || svc.Target != t.Name {
		return discovery.ErrFollowUnsupported
	}
	s, err := p.session(ctx, t, c)
	if err != nil {
		return err
	}
	ins, err := s.client.ContainerInspect(ctx, svc.Name)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", svc.Name, err)
	}
	// dockerd ends a follow at once for a container that is not running.
	if !ins.State.Running || ins.State.Restarting {
		status := ins.State.Status
		if ins.State.Status == "exited" || ins.State.Restarting {
			status += fmt.Sprintf(", exit code %d", ins.State.ExitCode)
		}
		return &NotRunningError{Name: svc.Name, Status: status}
	}
	return s.client.FollowContainerLogs(ctx, svc.Name, ins.Config.Tty, func(l RawLogLine) {
		emit(model.LogLine{At: l.At, Stream: l.Stream, Text: l.Text})
	})
}

// Discover lists all containers, including stopped ones.
func (p *Provider) Discover(ctx context.Context, t model.Target, c connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	s, err := p.session(ctx, t, c)
	if err != nil {
		return nil, nil, err
	}
	list, err := s.client.ContainerList(ctx, true)
	if err != nil {
		return nil, nil, fmt.Errorf("list containers: %w", err)
	}

	var (
		svcs []model.Service
		gaps []model.CapabilityGap
	)
	for _, ct := range list {
		name := containerName(ct)
		id, err := model.NewServiceID(t.Name, model.KindContainer, name)
		if err != nil {
			gaps = append(gaps, model.CapabilityGap{
				Target: t.Name, Provider: Name, Check: "discover",
				Reason: fmt.Sprintf("skipped container %s: %v", shortID(ct.ID), err),
			})
			continue
		}
		labels := filterLabels(ct.Labels)
		typ, src := discovery.Classify(ct.Image, labels)
		meta := map[string]any{"container_id": shortID(ct.ID)}
		if n := labels[labelComposeNumber]; n != "" && n != "1" {
			meta["replica"] = n
		}
		svcs = append(svcs, model.Service{
			ID:             id,
			Target:         t.Name,
			Name:           name,
			Kind:           model.KindContainer,
			Type:           typ,
			TypeSource:     src,
			Project:        labels[labelComposeProject],
			ComposeService: labels[labelComposeService],
			Image:          ct.Image,
			Labels:         labels,
			Meta:           meta,
		})
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].ID < svcs[j].ID })
	return svcs, gaps, nil
}

// Collect inspects every container and records engine information.
func (p *Provider) Collect(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	s, err := p.session(ctx, t, c)
	if err != nil {
		return nil, nil, err
	}
	now := p.now()

	var (
		obs  []model.Observation
		gaps []model.CapabilityGap
	)

	if v, err := s.client.Version(ctx); err != nil {
		gaps = append(gaps, model.CapabilityGap{Target: t.Name, Provider: Name, Check: "engine.version", Reason: err.Error()})
	} else {
		o, err := model.NewObservation(t.Name, Name, model.ObsDockerEngine, "", now, model.DockerEngine{
			Context: s.endpoint.Context, Host: s.endpoint.Host, Source: s.endpoint.Source, Via: s.viaText(),
			Version: v.Version, APIVersion: v.APIVersion, OS: v.Os, Arch: v.Arch, Platform: v.Platform.Name,
		})
		if err != nil {
			return nil, nil, err
		}
		obs = append(obs, o)
	}

	since := now.Add(-opt.Window)
	events, evErr := p.events(ctx, s.client, since, now)
	if evErr != nil {
		gaps = append(gaps, model.CapabilityGap{Target: t.Name, Provider: Name, Check: "events", Reason: evErr.Error()})
	}

	type result struct {
		obs  []model.Observation
		gaps []model.CapabilityGap
		pid  *pidRef
		// sharedNet is set when the container has no network namespace of its
		// own (host or another container's), so its socket table is not its own.
		sharedNet string
	}
	results := make([]result, len(svcs))
	sem := make(chan struct{}, max(opt.Concurrency, 1))
	var wg sync.WaitGroup
	for i, svc := range svcs {
		if svc.Kind != model.KindContainer {
			continue
		}
		cid, _ := svc.Meta["container_id"].(string)
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := &results[i]
			gap := func(check string, err error) {
				reason := err.Error()
				var apiErr *APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					reason = "container disappeared during scan"
				}
				res.gaps = append(res.gaps, model.CapabilityGap{Target: t.Name, Provider: Name, Check: check + " " + svc.Name, Service: svc.ID, Reason: reason})
			}
			add := func(kind string, payload any) {
				o, err := model.NewObservation(t.Name, Name, kind, svc.ID, now, payload)
				if err != nil {
					gap(kind, err)
					return
				}
				res.obs = append(res.obs, o)
			}

			ins, err := s.client.ContainerInspect(ctx, cid)
			if err != nil {
				gap("inspect", err)
				return
			}
			add(model.ObsContainerState, stateOf(ins))

			var nginxRefs []model.HostReference
			if svc.Type == "nginx" {
				refs, err := nginxReferences(ctx, s.client, cid)
				var apiErr *APIError
				switch {
				case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
					res.gaps = append(res.gaps, model.CapabilityGap{Target: t.Name, Provider: Name, Check: "nginx config " + svc.Name, Service: svc.ID,
						Reason: "no " + nginx.ConfigDir + " in the container (configuration kept elsewhere); its upstreams are not in the graph"})
				case err != nil:
					gap("nginx config", err)
				}
				nginxRefs = refs
			}
			add(model.ObsContainerNetwork, networkOf(ins, nginxRefs))
			if opt.Config {
				add(model.ObsContainerConfig, configOf(ins))
			}
			if ins.State.Running && ins.State.Pid > 0 {
				if mode := ins.HostConfig.NetworkMode; mode == "host" || strings.HasPrefix(mode, "container:") {
					res.sharedNet = svc.Name
				} else {
					res.pid = &pidRef{svc: svc.ID, name: svc.Name, fullID: ins.ID, pid: ins.State.Pid}
				}
			}

			if evErr == nil {
				add(model.ObsContainerEvents, eventsFor(events, ins.ID, now))
			}

			if opt.LogTail > 0 {
				raw, err := s.client.ContainerLogs(ctx, cid, ins.Config.Tty, opt.LogTail, since)
				if err != nil {
					gap("logs", err)
					return
				}
				add(model.ObsContainerLogs, logsOf(raw, since, opt.LogTail))
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var (
		pids      []pidRef
		sharedNet []string
	)
	for _, r := range results {
		obs = append(obs, r.obs...)
		gaps = append(gaps, r.gaps...)
		if r.pid != nil {
			pids = append(pids, *r.pid)
		}
		if r.sharedNet != "" {
			sharedNet = append(sharedNet, r.sharedNet)
		}
	}
	if len(sharedNet) > 0 {
		gaps = append(gaps, sharedNetGap(t.Name, sharedNet))
	}

	conns, cgaps := connections(ctx, c, t.Name, pids)
	gaps = append(gaps, cgaps...)
	for _, r := range pids {
		cc, ok := conns[r.svc]
		if !ok {
			continue
		}
		o, err := model.NewObservation(t.Name, Name, model.ObsContainerConnections, r.svc, now, cc)
		if err != nil {
			return nil, nil, err
		}
		obs = append(obs, o)
	}
	return obs, gaps, nil
}

// overflowThreshold is the raw event count from which coverage is treated as partial.
const overflowThreshold = DaemonEventBuffer * 3 / 4

// maxEventsPerContainer bounds events kept per container (a restart loop can emit thousands).
const maxEventsPerContainer = 200

// eventWindow is the replayed events of one target, grouped by full container ID,
// with the window they actually cover.
type eventWindow struct {
	byContainer map[string][]Event
	// since is when coverage starts: the requested start, or the oldest replayed
	// event when the daemon's buffer overflowed.
	since     time.Time
	truncated bool
}

// events fetches lifecycle events once per target.
func (p *Provider) events(ctx context.Context, c *Client, since, until time.Time) (eventWindow, error) {
	rep, err := c.ContainerEvents(ctx, since, until)
	if err != nil {
		return eventWindow{}, err
	}
	w := eventWindow{byContainer: map[string][]Event{}, since: since.UTC()}
	// A (nearly) full buffer means older events in the window were probably discarded
	// by dockerd. The threshold is deliberately below 256: a real server returned 248
	// exec_* events for a 2h window. Erring this way only understates coverage, which
	// is safe; overstating it would turn "not seen" into "did not happen".
	if rep.Raw >= overflowThreshold && rep.Oldest.After(since) {
		w.since, w.truncated = rep.Oldest, true
	}
	for _, e := range rep.Events {
		w.byContainer[e.Actor.ID] = append(w.byContainer[e.Actor.ID], e)
	}
	return w, nil
}

func eventsFor(w eventWindow, id string, until time.Time) model.ContainerEvents {
	evs := w.byContainer[id]
	out := model.ContainerEvents{Since: w.since, Until: until.UTC(), Events: []model.ContainerEvent{}, Truncated: w.truncated}
	if len(evs) > maxEventsPerContainer {
		evs = evs[len(evs)-maxEventsPerContainer:] // keep the most recent
		out.Truncated = true
	}
	for _, e := range evs {
		action, detail, _ := strings.Cut(e.Action, ":")
		ce := model.ContainerEvent{At: e.At(), Action: action}
		if action == "health_status" {
			ce.Health = strings.TrimSpace(detail)
		}
		if action == "die" {
			if code, err := strconv.Atoi(e.Actor.Attributes["exitCode"]); err == nil {
				ce.ExitCode = &code
			}
		}
		out.Events = append(out.Events, ce)
	}
	return out
}

func logsOf(raw []RawLogLine, since time.Time, tail int) model.ContainerLogs {
	out := model.ContainerLogs{Since: since.UTC(), Tail: tail, Lines: make([]model.LogLine, 0, len(raw))}
	for _, l := range raw {
		out.Lines = append(out.Lines, model.LogLine{At: l.At, Stream: l.Stream, Text: l.Text})
		if strings.HasSuffix(l.Text, "…") && len(l.Text) > maxLineBytes {
			out.Truncated = true
		}
	}
	if len(raw) >= tail {
		out.Truncated = true
	}
	return out
}

func stateOf(c ContainerJSON) model.ContainerState {
	st := model.ContainerState{
		ContainerID:   shortID(c.ID),
		Status:        c.State.Status,
		Running:       c.State.Running,
		Restarting:    c.State.Restarting,
		OOMKilled:     c.State.OOMKilled,
		ExitCode:      c.State.ExitCode,
		Error:         c.State.Error,
		StartedAt:     parseDockerTime(c.State.StartedAt),
		FinishedAt:    parseDockerTime(c.State.FinishedAt),
		RestartCount:  c.RestartCount,
		RestartPolicy: c.HostConfig.RestartPolicy.Name,
		Ports:         portsOf(c),
	}
	if h := c.State.Health; h != nil {
		st.Health = h.Status
		st.FailingStreak = h.FailingStreak
		if n := len(h.Log); n > 0 {
			st.LastProbeOutput = truncate(strings.TrimSpace(h.Log[n-1].Output), maxProbeOutput)
		}
	}
	return st
}

// portsOf flattens NetworkSettings.Ports ("5432/tcp" → bindings) into a sorted list.
func portsOf(c ContainerJSON) []model.PortMapping {
	var out []model.PortMapping
	for spec, bindings := range c.NetworkSettings.Ports {
		portStr, proto, _ := strings.Cut(spec, "/")
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			continue
		}
		if proto == "" {
			proto = "tcp"
		}
		if len(bindings) == 0 {
			out = append(out, model.PortMapping{ContainerPort: uint16(port), Protocol: proto})
			continue
		}
		for _, b := range bindings {
			hp, _ := strconv.ParseUint(b.HostPort, 10, 16)
			out = append(out, model.PortMapping{ContainerPort: uint16(port), Protocol: proto, HostIP: b.HostIP, HostPort: uint16(hp)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ContainerPort != b.ContainerPort {
			return a.ContainerPort < b.ContainerPort
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		return a.HostPort < b.HostPort
	})
	return out
}

// parseDockerTime parses Docker's RFC 3339 timestamps; the zero time ("0001-01-01…") means unset.
func parseDockerTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return nil
	}
	t = t.UTC()
	return &t
}

func containerName(c ContainerSummary) string {
	for _, n := range c.Names {
		n = strings.TrimPrefix(n, "/")
		if n != "" && !strings.Contains(n, "/") { // "/a/b" are legacy link aliases
			return n
		}
	}
	return shortID(c.ID)
}

func filterLabels(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		for _, p := range exposedLabelPrefixes {
			if strings.HasPrefix(k, p) {
				out[k] = v
				break
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *session) viaText() string {
	if s.via == nil {
		return ""
	}
	return s.via()
}
