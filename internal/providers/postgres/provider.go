package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// Name is the provider name.
const Name = "postgres"

// ServiceType is the service type this provider measures.
const ServiceType = "postgres"

// Docs is where users learn how to give Causewalk a login.
const Docs = "docs/postgres.md"

// Provider measures PostgreSQL services other providers discovered (docker
// containers) by logging in with a read-only session and reading the
// statistics views. It never runs anything but the fixed queries in query.go.
type Provider struct {
	secrets connection.Secrets
	now     func() time.Time
	// dialTimeout bounds each connection attempt to one candidate address.
	dialTimeout time.Duration
}

// New returns the provider; secrets resolves keyring:// passwords.
func New(secrets connection.Secrets, now func() time.Time) *Provider {
	return &Provider{secrets: secrets, now: now, dialTimeout: 3 * time.Second}
}

var (
	_ discovery.Provider = (*Provider)(nil)
	_ discovery.Enricher = (*Provider)(nil)
)

// Name implements discovery.Provider.
func (*Provider) Name() string { return Name }

// Applies implements discovery.Provider. Whether there is anything to measure
// is only known once the other providers have discovered services.
func (*Provider) Applies(context.Context, model.Target, connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, nil, nil
}

// target is one PostgreSQL service to measure.
type target struct {
	svc    model.Service
	access model.PostgresAccess
	addrs  []string
}

// Enrich implements discovery.Enricher.
func (p *Provider) Enrich(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	state, network := containerFacts(obs)
	var todo []target
	var unconfigured []string
	for _, s := range svcs {
		if s.Type != ServiceType || s.Kind != model.KindContainer {
			continue
		}
		st, ok := state[s.ID]
		if !ok || !st.Running {
			continue // not running: the docker detectors report it
		}
		a, ok := accessFor(t.Postgres, s)
		if !ok {
			unconfigured = append(unconfigured, s.Name)
			continue
		}
		todo = append(todo, target{svc: s, access: a, addrs: candidates(st, network[s.ID], a.Port)})
	}

	var gaps []model.CapabilityGap
	if len(unconfigured) > 0 {
		slices.Sort(unconfigured)
		gaps = append(gaps, model.CapabilityGap{
			Target: t.Name, Provider: Name, Check: model.ObsPostgresStatus,
			Reason: fmt.Sprintf("no login configured for %s: add a postgres entry to target %s to check connections, locks and replication (see %s)",
				strings.Join(unconfigured, ", "), t.Name, Docs),
		})
	}

	out := make([]model.Observation, 0, len(todo))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(opt.Concurrency, 1))
	for _, tg := range todo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			o, ok, gs := p.measure(ctx, t, c, tg)
			mu.Lock()
			defer mu.Unlock()
			gaps = append(gaps, gs...)
			if ok {
				out = append(out, o)
			}
		}()
	}
	wg.Wait()
	slices.SortFunc(out, func(a, b model.Observation) int { return strings.Compare(string(a.Service), string(b.Service)) })
	slices.SortFunc(gaps, func(a, b model.CapabilityGap) int { return strings.Compare(a.Reason, b.Reason) })
	return out, gaps, nil
}

func (p *Provider) measure(ctx context.Context, t model.Target, c connection.Conn, tg target) (model.Observation, bool, []model.CapabilityGap) {
	gap := func(format string, args ...any) []model.CapabilityGap {
		return []model.CapabilityGap{{Target: t.Name, Provider: Name, Check: model.ObsPostgresStatus,
			Reason: tg.svc.Name + ": " + fmt.Sprintf(format, args...)}}
	}
	if len(tg.addrs) == 0 {
		return model.Observation{}, false, gap("no address to reach PostgreSQL on port %d (no published port or container IP)", port(tg.access.Port))
	}
	password := ""
	if tg.access.Password != "" {
		name, err := model.SecretRef(tg.access.Password)
		if err != nil {
			return model.Observation{}, false, gap("%v", err)
		}
		if password, err = p.secrets.Get(name); err != nil {
			return model.Observation{}, false, gap("%v", err)
		}
	}
	st, err := collect(ctx, &dialer{conn: c, addrs: tg.addrs, timeout: p.dialTimeout}, tg.access, password)
	if err != nil {
		return model.Observation{}, false, gap("%s", explain(err, tg.access))
	}
	o, err := model.NewObservation(t.Name, Name, model.ObsPostgresStatus, tg.svc.ID, p.now(), st)
	if err != nil {
		return model.Observation{}, false, gap("%v", err)
	}
	var gaps []model.CapabilityGap
	if !st.AllStatsVisible {
		// Counts and settings are still right; other roles' queries and waits are hidden.
		gaps = gap("role %s cannot see other roles' sessions, so long-running and blocked queries may be missing; run GRANT pg_monitor TO %s (%s)",
			st.User, st.User, Docs)
	}
	return o, true, gaps
}

// accessFor picks the login for a service: an entry naming the container,
// then one naming its Compose service, then "*".
func accessFor(list []model.PostgresAccess, s model.Service) (model.PostgresAccess, bool) {
	for _, want := range []string{s.Name, s.ComposeService, "*"} {
		if want == "" {
			continue
		}
		for _, a := range list {
			if a.Service == want {
				return a, true
			}
		}
	}
	return model.PostgresAccess{}, false
}

func port(p uint16) uint16 {
	if p == 0 {
		return model.DefaultPostgresPort
	}
	return p
}

// candidates lists the addresses PostgreSQL may be reached at from the
// target, most likely first: the host network, a published port, then the
// container's IPs (reachable from a Linux Docker host, not from Docker Desktop).
func candidates(st model.ContainerState, nw model.ContainerNetwork, containerPort uint16) []string {
	cp := port(containerPort)
	var out []string
	add := func(host string, p uint16) {
		a := net.JoinHostPort(host, strconv.Itoa(int(p)))
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if nw.Mode == "host" {
		add("127.0.0.1", cp)
	}
	for _, m := range st.Ports {
		if m.ContainerPort != cp || m.HostPort == 0 || (m.Protocol != "" && m.Protocol != "tcp") {
			continue
		}
		switch m.HostIP {
		case "", "0.0.0.0":
			add("127.0.0.1", m.HostPort)
		case "::":
			add("::1", m.HostPort)
		default:
			add(m.HostIP, m.HostPort)
		}
	}
	for _, n := range nw.Networks {
		if n.IP != "" {
			add(n.IP, cp)
		}
	}
	return out
}

// containerFacts decodes the docker observations the provider needs.
func containerFacts(obs []model.Observation) (map[model.ServiceID]model.ContainerState, map[model.ServiceID]model.ContainerNetwork) {
	state := map[model.ServiceID]model.ContainerState{}
	network := map[model.ServiceID]model.ContainerNetwork{}
	for _, o := range obs {
		switch o.Kind {
		case model.ObsContainerState:
			var v model.ContainerState
			if o.Decode(&v) == nil {
				state[o.Service] = v
			}
		case model.ObsContainerNetwork:
			var v model.ContainerNetwork
			if o.Decode(&v) == nil {
				network[o.Service] = v
			}
		}
	}
	return state, network
}

// dialer connects through the target connection (an SSH channel for remote
// targets), trying each candidate address until one answers.
type dialer struct {
	conn    connection.Dialer
	addrs   []string
	timeout time.Duration
	// used is the address that answered.
	used string
}

func (d *dialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var errs []error
	for _, a := range d.addrs {
		dctx, cancel := context.WithTimeout(ctx, d.timeout)
		nc, err := d.conn.DialContext(dctx, network, a)
		cancel()
		if err == nil {
			d.used = a
			return nc, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", a, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, &unreachableError{errors.Join(errs...)}
}

type unreachableError struct{ err error }

func (e *unreachableError) Error() string { return "cannot reach PostgreSQL: " + e.err.Error() }
func (e *unreachableError) Unwrap() error { return e.err }
