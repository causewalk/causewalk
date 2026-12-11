package redis

import (
	"context"
	"errors"
	"fmt"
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
const Name = "redis"

// serviceTypes are the service types that speak the Redis protocol.
var serviceTypes = []string{"redis", "valkey"}

// Docs is where users learn how to configure a password.
const Docs = "docs/redis.md"

// aclLogEntries is how many ACL LOG entries are read.
const aclLogEntries = "32"

// Provider measures Redis services other providers discovered (docker
// containers) with INFO and ACL LOG. It never sends anything else.
type Provider struct {
	secrets connection.Secrets
	now     func() time.Time
	// timeout bounds each dial and each command.
	timeout time.Duration
}

// New returns the provider; secrets resolves keyring:// passwords.
func New(secrets connection.Secrets, now func() time.Time) *Provider {
	return &Provider{secrets: secrets, now: now, timeout: 3 * time.Second}
}

var (
	_ discovery.Provider = (*Provider)(nil)
	_ discovery.Enricher = (*Provider)(nil)
)

// Name implements discovery.Provider.
func (*Provider) Name() string { return Name }

// Applies implements discovery.Provider.
func (*Provider) Applies(context.Context, model.Target, connection.Conn) (bool, []model.CapabilityGap, error) {
	return true, nil, nil
}

type target struct {
	svc    model.Service
	access model.RedisAccess
	addrs  []string
}

// Enrich implements discovery.Enricher. Services without a redis entry are
// tried without a password (Redis's default).
func (p *Provider) Enrich(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	state, network := discovery.ContainerFacts(obs)
	var todo []target
	for _, s := range svcs {
		if !slices.Contains(serviceTypes, s.Type) {
			continue
		}
		if addr, ok := discovery.DeclaredAddr(t, s, obs); ok {
			a, ok := accessFor(t.Redis, s)
			if !ok {
				a = model.RedisAccess{Service: s.Name}
			}
			todo = append(todo, target{svc: s, access: a, addrs: []string{addr}})
			continue
		}
		if s.Kind != model.KindContainer {
			continue
		}
		st, ok := state[s.ID]
		if !ok || !st.Running {
			continue // not running: the docker detectors report it
		}
		a, ok := accessFor(t.Redis, s)
		if !ok {
			a = model.RedisAccess{Service: s.Name}
		}
		todo = append(todo, target{svc: s, access: a, addrs: discovery.ContainerAddrs(st, network[s.ID], port(a.Port))})
	}

	var out []model.Observation
	var gaps []model.CapabilityGap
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
		return []model.CapabilityGap{{Target: t.Name, Provider: Name, Check: model.ObsRedisStatus,
			Reason: tg.svc.Name + ": " + fmt.Sprintf(format, args...)}}
	}
	if len(tg.addrs) == 0 {
		return model.Observation{}, false, gap("no address to reach Redis on port %d (no published port or container IP)", port(tg.access.Port))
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
	st, gs, err := p.collect(ctx, c, tg, password)
	if err != nil {
		return model.Observation{}, false, gap("%s", explain(err, tg.access, t.Name))
	}
	o, err := model.NewObservation(t.Name, Name, model.ObsRedisStatus, tg.svc.ID, p.now(), st)
	if err != nil {
		return model.Observation{}, false, gap("%v", err)
	}
	var gaps []model.CapabilityGap
	for _, g := range gs {
		gaps = append(gaps, gap("%s", g)...)
	}
	return o, true, gaps
}

// collect sends AUTH (when configured), INFO and ACL LOG. The returned
// strings are partial-failure notes (ACL LOG not readable).
func (p *Provider) collect(ctx context.Context, c connection.Dialer, tg target, password string) (model.RedisStatus, []string, error) {
	nc, addr, err := discovery.FirstReachable(ctx, c, "Redis", tg.addrs, p.timeout)
	if err != nil {
		return model.RedisStatus{}, nil, err
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	cl := newClient(nc, p.timeout)

	if password != "" {
		args := []string{"AUTH", password}
		if tg.access.User != "" {
			args = []string{"AUTH", tg.access.User, password}
		}
		if _, err := cl.do(args...); err != nil {
			return model.RedisStatus{}, nil, err
		}
	}
	reply, err := cl.do("INFO")
	if err != nil {
		return model.RedisStatus{}, nil, err
	}
	text, ok := reply.(string)
	if !ok {
		return model.RedisStatus{}, nil, errors.New("INFO: unexpected reply")
	}
	st := parseInfo(text)
	st.Address = addr

	var notes []string
	if major(st.Version) >= 6 {
		reply, err := cl.do("ACL", "LOG", aclLogEntries)
		var re *replyError
		switch {
		case errors.As(err, &re):
			notes = append(notes, fmt.Sprintf("ACL LOG not readable (%s), so recent failed logins are not checked; the user needs +acl|log", re.prefix()))
		case err != nil:
			return model.RedisStatus{}, nil, err
		default:
			st.AuthFailures = parseACLLog(reply)
		}
	}
	return st, notes, nil
}

// parseInfo reads the fields Causewalk uses from an INFO reply.
func parseInfo(text string) model.RedisStatus {
	kv := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			kv[k] = v
		}
	}
	i64 := func(k string) int64 {
		n, _ := strconv.ParseInt(kv[k], 10, 64)
		return n
	}
	st := model.RedisStatus{
		Version:                 kv["redis_version"],
		Mode:                    kv["redis_mode"],
		Role:                    kv["role"],
		UptimeSeconds:           i64("uptime_in_seconds"),
		Loading:                 kv["loading"] == "1",
		ConnectedClients:        int(i64("connected_clients")),
		BlockedClients:          int(i64("blocked_clients")),
		RejectedConnections:     i64("rejected_connections"),
		UsedMemory:              i64("used_memory"),
		MaxMemory:               i64("maxmemory"),
		MaxMemoryPolicy:         kv["maxmemory_policy"],
		EvictedKeys:             i64("evicted_keys"),
		RDBLastBgsaveStatus:     kv["rdb_last_bgsave_status"],
		RDBChangesSinceLastSave: i64("rdb_changes_since_last_save"),
		AOFEnabled:              kv["aof_enabled"] == "1",
		AOFLastWriteStatus:      kv["aof_last_write_status"],
		AOFLastBgrewriteStatus:  kv["aof_last_bgrewrite_status"],
	}
	if v := kv["valkey_version"]; v != "" {
		st.Version = v
	}
	if m := kv["server_mode"]; st.Mode == "" {
		st.Mode = m
	}
	if _, ok := kv["acl_access_denied_auth"]; ok {
		n := i64("acl_access_denied_auth")
		st.AuthDenied = &n
	}
	if usec, last := i64("server_time_usec"), i64("rdb_last_save_time"); usec > 0 && last > 0 {
		age := max(usec/1_000_000-last, 0)
		st.RDBLastSaveAgeSeconds = &age
	}
	return st
}

// parseACLLog keeps the entries with reason "auth". Entries are arrays of
// alternating field names and values.
func parseACLLog(reply any) []model.RedisAuthFailure {
	out := []model.RedisAuthFailure{}
	entries, _ := reply.([]any)
	for _, e := range entries {
		fields, _ := e.([]any)
		m := map[string]any{}
		for i := 0; i+1 < len(fields); i += 2 {
			if k, ok := fields[i].(string); ok {
				m[k] = fields[i+1]
			}
		}
		if m["reason"] != "auth" {
			continue
		}
		f := model.RedisAuthFailure{Username: str(m["username"]), Client: clientAddr(str(m["client-info"]))}
		if n, ok := m["count"].(int64); ok {
			f.Count = n
		}
		f.AgeSeconds, _ = strconv.ParseFloat(str(m["age-seconds"]), 64)
		out = append(out, f)
	}
	return out
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return ""
}

// clientAddr picks addr=… out of CLIENT INFO text.
func clientAddr(info string) string {
	for _, f := range strings.Fields(info) {
		if a, ok := strings.CutPrefix(f, "addr="); ok {
			return a
		}
	}
	return ""
}

func major(version string) int {
	m, _, _ := strings.Cut(version, ".")
	n, _ := strconv.Atoi(m)
	return n
}

func accessFor(list []model.RedisAccess, s model.Service) (model.RedisAccess, bool) {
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
	return model.RedisAccess{}, false
}

func port(p uint16) uint16 {
	if p == 0 {
		return model.DefaultRedisPort
	}
	return p
}

// explain turns a failure into an actionable gap reason. Server error
// replies never echo the password, but are redacted later like every gap.
func explain(err error, a model.RedisAccess, target string) string {
	var re *replyError
	if errors.As(err, &re) {
		switch re.prefix() {
		case "NOAUTH":
			return fmt.Sprintf("Redis requires authentication; add a redis entry with a keyring password to target %s (see %s)", target, Docs)
		case "WRONGPASS":
			return fmt.Sprintf("Redis rejected the login (wrong user or password); check the keyring entry (%s)", Docs)
		case "NOPERM":
			return fmt.Sprintf("user %s may not run INFO; grant +info (%s)", orDefault(a.User), Docs)
		}
		if strings.Contains(re.msg, "invalid password") {
			return fmt.Sprintf("Redis rejected the password; check the keyring entry (%s)", Docs)
		}
		if strings.Contains(re.msg, "without any password configured") {
			return "the redis entry has a password, but this Redis has none set; remove password from the entry"
		}
		return "Redis replied: " + re.msg
	}
	var un *discovery.UnreachableError
	if errors.As(err, &un) {
		return un.Error()
	}
	return err.Error()
}

func orDefault(u string) string {
	if u == "" {
		return "default"
	}
	return u
}
