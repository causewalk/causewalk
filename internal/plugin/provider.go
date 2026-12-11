package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/security"
	"github.com/causewalk/causewalk/pkg/sdk"
)

// Limits on what a plugin may return for one target.
const (
	maxObservations   = 10000
	maxObservationLen = 1 << 20
	maxGaps           = 200
	maxGapText        = 300
	dialTimeout       = 5 * time.Second
	ioTimeout         = 30 * time.Second
	initTimeout       = 10 * time.Second
	stopGrace         = 2 * time.Second
)

// Provider runs one installed plugin as an enricher. An untrusted, changed
// or invalid plugin never starts: Applies reports why as a gap.
type Provider struct {
	in      Installed
	version string
	now     func() time.Time
}

// NewProvider wraps an installed plugin. version is Causewalk's.
func NewProvider(in Installed, version string, now func() time.Time) *Provider {
	return &Provider{in: in, version: version, now: now}
}

// Providers wraps every installed plugin.
func Providers(ins []Installed, version string, now func() time.Time) []discovery.Provider {
	out := make([]discovery.Provider, len(ins))
	for i, in := range ins {
		out[i] = NewProvider(in, version, now)
	}
	return out
}

// Name implements discovery.Provider.
func (p *Provider) Name() string { return p.in.Name }

func (p *Provider) gap(t model.Target, reason string) model.CapabilityGap {
	return model.CapabilityGap{Target: t.Name, Provider: p.in.Name, Check: "plugin", Reason: reason}
}

// Applies implements discovery.Provider: only a trusted plugin runs.
func (p *Provider) Applies(_ context.Context, t model.Target, _ connection.Conn) (bool, []model.CapabilityGap, error) {
	if p.in.Status != StatusTrusted {
		return false, []model.CapabilityGap{p.gap(t, "plugin "+p.in.Name+" not loaded: "+p.in.Reason)}, nil
	}
	return true, nil, nil
}

// Enrich implements discovery.Enricher: it starts the plugin, hands it the
// target's services and the declared observations (redacted), brokers its
// host calls and validates what it returns. Every failure becomes a gap.
func (p *Provider) Enrich(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	res, gaps, err := p.run(ctx, t, c, svcs, obs, opt)
	if err != nil {
		gaps = append(gaps, p.gap(t, fmt.Sprintf("plugin %s failed: %v", p.in.Name, err)))
	}
	return res, gaps, nil
}

func (p *Provider) run(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	m := p.in.Manifest
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	proc, err := connection.StartPlugin(ctx, connection.PluginSpec{Dir: p.in.Dir, Executable: m.Executable, Digests: p.in.Digests})
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		_ = proc.Stop(stopGrace)
		if stderr := proc.Stderr(); len(stderr) > 0 {
			slog.Debug("plugin stderr", "plugin", m.Name, "target", t.Name, "stderr", security.String(string(stderr)))
		}
	}()

	b := newBroker(m, t, c, svcs, obs)
	defer b.closeAll()
	peer := sdk.NewPeer(proc.Stdout, proc.Stdin, b.handle)
	runErr := make(chan error, 1)
	go func() { runErr <- peer.Run(ctx) }()
	call := func(timeout time.Duration, method string, params, result any) error {
		cctx := ctx
		if timeout > 0 {
			var c context.CancelFunc
			cctx, c = context.WithTimeout(ctx, timeout)
			defer c()
		}
		err := peer.Call(cctx, method, params, result)
		if errors.Is(err, sdk.ErrClosed) {
			select {
			case rerr := <-runErr:
				if rerr != nil {
					return fmt.Errorf("%s: %w", method, rerr)
				}
			default:
			}
			return fmt.Errorf("%s: the plugin exited", method)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", method, err)
		}
		return nil
	}

	var init sdk.InitializeResult
	if err := call(initTimeout, sdk.MethodInitialize, sdk.InitializeParams{ProtocolVersion: sdk.ProtocolVersion, CausewalkVersion: p.version}, &init); err != nil {
		return nil, nil, err
	}
	if init.ProtocolVersion != sdk.ProtocolVersion {
		return nil, nil, fmt.Errorf("plugin speaks protocol %d, Causewalk %d", init.ProtocolVersion, sdk.ProtocolVersion)
	}
	if init.Name != m.Name {
		return nil, nil, fmt.Errorf("plugin calls itself %q, its manifest %q", init.Name, m.Name)
	}

	now := p.now()
	params := sdk.EnrichParams{
		Target:        sdk.TargetInfo{Name: t.Name, Connection: string(t.Connection.Type)},
		Services:      inputServices(t, svcs),
		Observations:  inputObservations(t, m.Observations, obs),
		WindowSeconds: int(opt.Window / time.Second),
		LogTail:       opt.LogTail,
		Now:           now,
	}
	var out sdk.EnrichResult
	b.setActive(true)
	err = call(0, sdk.MethodEnrich, params, &out)
	b.setActive(false)
	if err != nil {
		return nil, nil, err
	}
	_ = call(stopGrace, sdk.MethodShutdown, struct{}{}, nil)
	observations, gaps := p.accept(t, svcs, out, now)
	return observations, gaps, nil
}

// inputServices converts the target's services; labels are redacted.
func inputServices(t model.Target, svcs []model.Service) []sdk.Service {
	out := []sdk.Service{}
	for _, s := range svcs {
		if s.Target != t.Name {
			continue
		}
		out = append(out, sdk.Service{
			ID: string(s.ID), Target: s.Target, Name: s.Name, Kind: string(s.Kind), Type: s.Type,
			Project: s.Project, ComposeService: s.ComposeService, Image: s.Image, Labels: security.StringMap(s.Labels),
		})
	}
	return out
}

// inputObservations passes the target's observations of the declared kinds,
// redacted like any output; one that cannot be redacted is left out.
func inputObservations(t model.Target, kinds []string, obs []model.Observation) []sdk.Observation {
	out := []sdk.Observation{}
	for _, o := range obs {
		if o.Target != t.Name || !slices.Contains(kinds, o.Kind) {
			continue
		}
		if o.Kind == model.ObsContainerLogs {
			o = redactLogLines(o)
		}
		data, ok := security.JSON(o.Data)
		if !ok {
			continue
		}
		out = append(out, sdk.Observation{Service: string(o.Service), Provider: o.Provider, Kind: o.Kind, At: o.At, Data: data})
	}
	return out
}

// redactLogLines masks secrets spanning several lines (a PEM key printed
// line by line) before the per-string pass, like the engine does.
func redactLogLines(o model.Observation) model.Observation {
	var logs model.ContainerLogs
	if err := o.Decode(&logs); err != nil {
		return o
	}
	texts := make([]string, len(logs.Lines))
	for i, l := range logs.Lines {
		texts[i] = l.Text
	}
	for i, s := range security.Lines(texts) {
		logs.Lines[i].Text = s
	}
	redone, err := model.NewObservation(o.Target, o.Provider, o.Kind, o.Service, o.At, logs)
	if err != nil {
		return o
	}
	return redone
}

// accept validates the plugin's result: own kinds or plugin.finding, known
// services, bounded sizes. What fails is reported as one gap, not dropped
// silently.
func (p *Provider) accept(t model.Target, svcs []model.Service, res sdk.EnrichResult, now time.Time) ([]model.Observation, []model.CapabilityGap) {
	known := map[model.ServiceID]bool{}
	for _, s := range svcs {
		if s.Target == t.Name {
			known[s.ID] = true
		}
	}
	var (
		out     []model.Observation
		gaps    []model.CapabilityGap
		dropped []string
	)
	for i, o := range res.Observations {
		if i >= maxObservations {
			dropped = append(dropped, fmt.Sprintf("%d observations over the limit of %d", len(res.Observations)-maxObservations, maxObservations))
			break
		}
		switch {
		case o.Kind != sdk.KindFinding && !strings.HasPrefix(o.Kind, p.in.Name+"."):
			dropped = append(dropped, "kind "+o.Kind+" (want "+p.in.Name+".<kind> or "+sdk.KindFinding+")")
			continue
		case !kindPattern.MatchString(o.Kind):
			dropped = append(dropped, "kind "+strconv.Quote(o.Kind))
			continue
		case o.Service != "" && !known[model.ServiceID(o.Service)]:
			dropped = append(dropped, "unknown service "+o.Service)
			continue
		case len(o.Data) > maxObservationLen || !json.Valid(o.Data):
			dropped = append(dropped, o.Kind+" with invalid or oversized data")
			continue
		}
		at := o.At
		if at.IsZero() {
			at = now
		}
		out = append(out, model.Observation{Service: model.ServiceID(o.Service), Target: t.Name, Provider: p.in.Name,
			Kind: o.Kind, At: at.UTC(), Data: o.Data})
	}
	for i, g := range res.Gaps {
		if i >= maxGaps {
			break
		}
		if g.Service != "" && !known[model.ServiceID(g.Service)] {
			continue
		}
		check := clip(g.Check, 80)
		if check == "" {
			check = "plugin"
		}
		reason := clip(g.Reason, maxGapText)
		if g.Service != "" {
			reason = g.Service + ": " + reason
		}
		gaps = append(gaps, model.CapabilityGap{Target: t.Name, Provider: p.in.Name, Check: check, Reason: reason})
	}
	if len(dropped) > 0 {
		gaps = append(gaps, p.gap(t, clip("plugin "+p.in.Name+" returned observations that were dropped: "+strings.Join(dropped, "; "), maxGapText)))
	}
	return out, gaps
}

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// ---------------------------------------------------------------------------

// broker answers a plugin's host.* calls with the target's connection, within
// what its manifest declares and only while an enrich call runs.
type broker struct {
	m      Manifest
	target model.Target
	conn   connection.Conn
	svcs   map[model.ServiceID]model.Service
	obs    []model.Observation

	mu      sync.Mutex
	active  bool
	next    int
	streams map[int]net.Conn
}

func newBroker(m Manifest, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation) *broker {
	b := &broker{m: m, target: t, conn: c, svcs: map[model.ServiceID]model.Service{}, obs: obs, streams: map[int]net.Conn{}}
	for _, s := range svcs {
		if s.Target == t.Name {
			b.svcs[s.ID] = s
		}
	}
	return b
}

func (b *broker) setActive(on bool) {
	b.mu.Lock()
	b.active = on
	b.mu.Unlock()
	if !on {
		b.closeAll()
	}
}

func (b *broker) closeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, c := range b.streams {
		_ = c.Close()
		delete(b.streams, id)
	}
}

func refused(format string, args ...any) error {
	return &sdk.Error{Code: sdk.CodeRefused, Message: fmt.Sprintf(format, args...)}
}

func (b *broker) handle(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	b.mu.Lock()
	active := b.active
	b.mu.Unlock()
	if !active {
		return nil, refused("%s is only allowed during enrich", method)
	}
	decode := func(v any) error {
		if err := json.Unmarshal(raw, v); err != nil {
			return &sdk.Error{Code: sdk.CodeInvalidParams, Message: err.Error()}
		}
		return nil
	}
	switch method {
	case sdk.MethodRun:
		var in sdk.RunParams
		if err := decode(&in); err != nil {
			return nil, err
		}
		return b.run(ctx, in)
	case sdk.MethodDial:
		var in sdk.DialParams
		if err := decode(&in); err != nil {
			return nil, err
		}
		return b.dial(ctx, in)
	case sdk.MethodSend:
		var in sdk.SendParams
		if err := decode(&in); err != nil {
			return nil, err
		}
		c, err := b.stream(in.Stream)
		if err != nil {
			return nil, err
		}
		_ = c.SetWriteDeadline(time.Now().Add(ioTimeout))
		if _, err := c.Write(in.Data); err != nil {
			return nil, &sdk.Error{Code: sdk.CodeInternal, Message: "send: " + err.Error()}
		}
		return struct{}{}, nil
	case sdk.MethodRecv:
		var in sdk.RecvParams
		if err := decode(&in); err != nil {
			return nil, err
		}
		return b.recv(in)
	case sdk.MethodClose:
		var in sdk.CloseParams
		if err := decode(&in); err != nil {
			return nil, err
		}
		b.mu.Lock()
		c, ok := b.streams[in.Stream]
		delete(b.streams, in.Stream)
		b.mu.Unlock()
		if ok {
			_ = c.Close()
		}
		return struct{}{}, nil
	default:
		return nil, &sdk.Error{Code: sdk.CodeMethodNotFound, Message: "unknown method " + method}
	}
}

func (b *broker) run(ctx context.Context, in sdk.RunParams) (any, error) {
	if !slices.Contains(b.m.Commands, in.Command) {
		return nil, refused("command %q is not declared in %s", in.Command, ManifestFile)
	}
	res, err := b.conn.Run(ctx, connection.CommandID(in.Command), in.Args...)
	if err != nil {
		return nil, &sdk.Error{Code: sdk.CodeInternal, Message: err.Error()}
	}
	return sdk.RunResult{Stdout: res.Stdout, Stderr: res.Stderr, ExitCode: res.ExitCode, Truncated: res.Truncated}, nil
}

func (b *broker) dial(ctx context.Context, in sdk.DialParams) (any, error) {
	if !slices.Contains(b.m.DialPorts, in.Port) {
		return nil, refused("port %d is not declared in %s", in.Port, ManifestFile)
	}
	svc, ok := b.svcs[model.ServiceID(in.Service)]
	if !ok {
		return nil, refused("unknown service %q on target %s", in.Service, b.target.Name)
	}
	addrs := b.addrs(svc, in.Port)
	if len(addrs) == 0 {
		return nil, refused("no known address for port %d of %s", in.Port, svc.Name)
	}
	b.mu.Lock()
	full := len(b.streams) >= sdk.MaxStreams
	b.mu.Unlock()
	if full {
		return nil, refused("at most %d connections may be open", sdk.MaxStreams)
	}
	nc, _, err := discovery.FirstReachable(ctx, b.conn, svc.Name, addrs, dialTimeout)
	if err != nil {
		return nil, &sdk.Error{Code: sdk.CodeInternal, Message: err.Error()}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active {
		_ = nc.Close()
		return nil, refused("enrich has ended")
	}
	b.next++
	b.streams[b.next] = nc
	return sdk.DialResult{Stream: b.next}, nil
}

// addrs lists where a service's port is reached, like the built-in
// enrichers: a container's addresses, or a declared service's own address
// when its port is the one asked for.
func (b *broker) addrs(s model.Service, port int) []string {
	switch s.Kind {
	case model.KindContainer:
		state, network := discovery.ContainerFacts(b.obs)
		return discovery.ContainerAddrs(state[s.ID], network[s.ID], uint16(port)) //nolint:gosec // port validated 1-65535 by the manifest
	case model.KindEndpoint:
		addr, ok := discovery.DeclaredAddr(b.target, s, b.obs)
		if !ok {
			return nil
		}
		if _, p, err := net.SplitHostPort(addr); err == nil && p == strconv.Itoa(port) {
			return []string{addr}
		}
	}
	return nil
}

func (b *broker) stream(id int) (net.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.streams[id]
	if !ok {
		return nil, refused("no open stream %d", id)
	}
	return c, nil
}

func (b *broker) recv(in sdk.RecvParams) (any, error) {
	c, err := b.stream(in.Stream)
	if err != nil {
		return nil, err
	}
	n := min(max(in.Max, 1), sdk.MaxRecv)
	wait := time.Duration(in.TimeoutMS) * time.Millisecond
	if wait <= 0 {
		wait = sdk.DefaultRecvW
	}
	wait = min(wait, sdk.MaxRecvWait)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, n)
	got, err := c.Read(buf)
	res := sdk.RecvResult{Data: buf[:got]}
	var ne net.Error
	switch {
	case err == nil:
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.EOF):
		res.EOF = true
	default:
		return nil, &sdk.Error{Code: sdk.CodeInternal, Message: "recv: " + err.Error()}
	}
	return res, nil
}
