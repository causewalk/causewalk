package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/security"
)

// fakeServer speaks enough of the PostgreSQL protocol for pgx: startup with
// cleartext password auth and simple queries answered from canned rows. It
// records every statement so tests can check nothing else is sent.
type fakeServer struct {
	password    string
	inRecovery  bool
	statsHidden bool

	mu      sync.Mutex
	queries []string
	params  []map[string]string
}

const (
	oidBool   = 16
	oidInt8   = 20
	oidInt4   = 23
	oidText   = 25
	oidFloat8 = 701
	oidInt4s  = 1007
)

type col struct {
	name string
	oid  uint32
}

func (s *fakeServer) serve(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	be := pgproto3.NewBackend(c, c)
	msg, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	if _, ok := msg.(*pgproto3.SSLRequest); ok {
		if _, err := c.Write([]byte("N")); err != nil {
			return
		}
		if msg, err = be.ReceiveStartupMessage(); err != nil {
			return
		}
	}
	sm, ok := msg.(*pgproto3.StartupMessage)
	if !ok {
		t.Errorf("unexpected startup message %T", msg)
		return
	}
	s.mu.Lock()
	s.params = append(s.params, sm.Parameters)
	s.mu.Unlock()

	if s.password != "" {
		be.Send(&pgproto3.AuthenticationCleartextPassword{})
		if err := be.Flush(); err != nil {
			return
		}
		if err := be.SetAuthType(pgproto3.AuthTypeCleartextPassword); err != nil {
			t.Error(err)
			return
		}
		m, err := be.Receive()
		if err != nil {
			return
		}
		pm, ok := m.(*pgproto3.PasswordMessage)
		if !ok || pm.Password != s.password {
			be.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01",
				Message: fmt.Sprintf("password authentication failed for user %q", sm.Parameters["user"])})
			_ = be.Flush()
			return
		}
	}
	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: sm.Parameters["client_encoding"]})
	be.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := be.Flush(); err != nil {
		return
	}
	for {
		m, err := be.Receive()
		if err != nil {
			return
		}
		switch q := m.(type) {
		case *pgproto3.Query:
			s.mu.Lock()
			s.queries = append(s.queries, q.String)
			s.mu.Unlock()
			cols, rows, ok := s.answer(q.String)
			if !ok {
				be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42601", Message: "unexpected statement"})
			} else {
				fields := make([]pgproto3.FieldDescription, len(cols))
				for i, c := range cols {
					fields[i] = pgproto3.FieldDescription{Name: []byte(c.name), DataTypeOID: c.oid, DataTypeSize: -1, TypeModifier: -1}
				}
				be.Send(&pgproto3.RowDescription{Fields: fields})
				for _, r := range rows {
					vals := make([][]byte, len(r))
					for i, v := range r {
						if v != nil {
							vals[i] = []byte(*v)
						}
					}
					be.Send(&pgproto3.DataRow{Values: vals})
				}
				be.Send(&pgproto3.CommandComplete{CommandTag: []byte(fmt.Sprintf("SELECT %d", len(rows)))})
			}
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if err := be.Flush(); err != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		default:
			t.Errorf("unexpected message %T", m)
			return
		}
	}
}

func v(s string) *string { return &s }

func (s *fakeServer) answer(sql string) ([]col, [][]*string, bool) {
	switch sql {
	case qSettings:
		visible := "t"
		if s.statsHidden {
			visible = "f"
		}
		rec := "f"
		if s.inRecovery {
			rec = "t"
		}
		return []col{{"v", oidText}, {"n", oidInt4}, {"r", oidBool}, {"m", oidInt4}, {"res", oidInt4}, {"u", oidText}, {"vis", oidBool}},
			[][]*string{{v("16.4"), v("160004"), v(rec), v("100"), v("3"), v("causewalk"), v(visible)}}, true
	case qConnections:
		return []col{{"state", oidText}, {"count", oidInt4}},
			[][]*string{{v("active"), v("3")}, {v("idle in transaction"), v("1")}, {v("idle"), v("80")}}, true
	case qTopClients:
		return []col{{"u", oidText}, {"a", oidText}, {"c", oidText}, {"n", oidInt4}},
			[][]*string{{v("shop"), v("orders-api"), v("172.18.0.5"), v("60")}}, true
	case qSessions:
		cols := []col{{"pid", oidInt4}, {"u", oidText}, {"a", oidText}, {"c", oidText}, {"s", oidText}, {"q", oidFloat8},
			{"x", oidFloat8}, {"st", oidFloat8}, {"wt", oidText}, {"w", oidText}, {"b", oidInt4s}, {"query", oidText}}
		return cols, [][]*string{
			{v("812"), v("shop"), v("stock-worker"), v("172.18.0.7"), v("idle in transaction"), v("845.2"), v("846"), v("845.2"),
				v("Client"), v("ClientRead"), v("{}"), v("UPDATE stock SET reserved = reserved + 1")},
			{v("901"), v("shop"), v("orders-api"), v("172.18.0.5"), v("active"), v("610"), v("610"), v("610"),
				v("Lock"), v("transactionid"), v("{812}"), v("UPDATE stock SET reserved = reserved - 1")},
		}, true
	case qReplicas:
		return []col{{"n", oidText}, {"c", oidText}, {"s", oidText}, {"ss", oidText}, {"lag", oidFloat8}, {"b", oidInt8}},
			[][]*string{{v("replica-1"), v("172.18.0.4"), v("streaming"), v("async"), nil, v("0")}}, true
	case qReceiver:
		return []col{{"s", oidText}, {"d", oidFloat8}, {"p", oidInt8}},
			[][]*string{{v("streaming"), v("12.5"), v("0")}}, true
	}
	return nil, nil, false
}

// fakeConn routes dials for answering addresses to the fake server and
// refuses all others; it runs no commands.
type fakeConn struct {
	t      *testing.T
	srv    *fakeServer
	answer map[string]bool

	mu     sync.Mutex
	dialed []string
}

func (f *fakeConn) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, network+" "+addr)
	f.mu.Unlock()
	if !f.answer[addr] {
		return nil, fmt.Errorf("dial %s %s: connection refused", network, addr)
	}
	client, server := net.Pipe()
	go f.srv.serve(f.t, server)
	return client, nil
}

func (f *fakeConn) Run(context.Context, connection.CommandID, ...string) (connection.Result, error) {
	return connection.Result{}, errors.New("no commands in this test")
}
func (f *fakeConn) Describe() connection.Info { return connection.Info{Type: "fake"} }
func (f *fakeConn) Close() error              { return nil }

var now = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// docker returns a running postgres container as the docker provider reports it.
func docker(t *testing.T, name string, ports []model.PortMapping, nets ...string) (model.Service, []model.Observation) {
	t.Helper()
	id := model.MustServiceID("srv", model.KindContainer, name)
	svc := model.Service{ID: id, Target: "srv", Name: name, Kind: model.KindContainer, Type: "postgres",
		TypeSource: model.TypeFromImage, ComposeService: "db", Project: "shop"}
	st, err := model.NewObservation("srv", "docker", model.ObsContainerState, id, now,
		model.ContainerState{Status: "running", Running: true, Ports: ports})
	if err != nil {
		t.Fatal(err)
	}
	nw := model.ContainerNetwork{Mode: "bridge"}
	for _, ip := range nets {
		nw.Networks = append(nw.Networks, model.NetworkAttachment{Name: "shop_default", IP: ip})
	}
	no, err := model.NewObservation("srv", "docker", model.ObsContainerNetwork, id, now, nw)
	if err != nil {
		t.Fatal(err)
	}
	return svc, []model.Observation{st, no}
}

func enrich(t *testing.T, p *Provider, tg model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation) ([]model.Observation, []model.CapabilityGap) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, gaps, err := p.Enrich(ctx, tg, c, svcs, obs, discovery.CollectOptions{Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	return out, gaps
}

func TestEnrichReadsStatusReadOnly(t *testing.T) {
	t.Parallel()
	srv := &fakeServer{password: "s3cret-pw"}
	// The published port refuses (e.g. bound elsewhere); the container IP answers.
	c := &fakeConn{t: t, srv: srv, answer: map[string]bool{"172.18.0.3:5432": true}}
	svc, obs := docker(t, "shop-db-1", []model.PortMapping{{ContainerPort: 5432, Protocol: "tcp", HostIP: "0.0.0.0", HostPort: 15432}}, "172.18.0.3")
	tg := model.Target{Name: "srv", Postgres: []model.PostgresAccess{{Service: "db", User: "causewalk", Password: "keyring://srv-pg"}}}
	p := New(connection.MemorySecrets{"srv-pg": "s3cret-pw"}, func() time.Time { return now })

	out, gaps := enrich(t, p, tg, c, []model.Service{svc}, obs)
	if len(gaps) != 0 {
		t.Fatalf("gaps: %+v", gaps)
	}
	if len(out) != 1 || out[0].Kind != model.ObsPostgresStatus || out[0].Service != svc.ID || out[0].Provider != Name || !out[0].At.Equal(now) {
		t.Fatalf("observations: %+v", out)
	}
	var st model.PostgresStatus
	if err := out[0].Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Address != "172.18.0.3:5432" || st.Version != "16.4" || st.MaxConnections != 100 || st.ReservedConnections != 3 ||
		st.Connections["idle"] != 80 || !st.AllStatsVisible || len(st.TopClients) != 1 {
		t.Errorf("status: %+v", st)
	}
	if len(st.Sessions) != 2 || st.Sessions[1].PID != 901 || len(st.Sessions[1].BlockedBy) != 1 || st.Sessions[1].BlockedBy[0] != 812 ||
		st.Sessions[0].StateSeconds != 845.2 {
		t.Errorf("sessions: %+v", st.Sessions)
	}
	if st.Replication == nil || len(st.Replication.Replicas) != 1 || st.Replication.Replicas[0].ReplayLagSeconds != nil {
		t.Errorf("replication: %+v", st.Replication)
	}

	c.mu.Lock()
	dialed := strings.Join(c.dialed, ",")
	c.mu.Unlock()
	if !strings.HasPrefix(dialed, "tcp 127.0.0.1:15432,tcp 172.18.0.3:5432") {
		t.Errorf("dial order: %s (want the published port first, then the container IP)", dialed)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, q := range srv.queries {
		if _, _, ok := srv.answer(q); !ok {
			t.Errorf("unexpected statement sent: %q", q)
		}
	}
	for _, params := range srv.params {
		if params["default_transaction_read_only"] != "on" || params["application_name"] != "causewalk" || params["statement_timeout"] == "" {
			t.Errorf("session parameters: %v", params)
		}
		if params["user"] != "causewalk" || params["database"] != "postgres" {
			t.Errorf("login: %v", params)
		}
	}
}

func TestEnrichStandby(t *testing.T) {
	t.Parallel()
	srv := &fakeServer{inRecovery: true}
	c := &fakeConn{t: t, srv: srv, answer: map[string]bool{"172.18.0.4:5432": true}}
	svc, obs := docker(t, "replica", nil, "172.18.0.4")
	tg := model.Target{Name: "srv", Postgres: []model.PostgresAccess{{Service: "*", User: "causewalk"}}}
	out, gaps := enrich(t, New(connection.MemorySecrets{}, func() time.Time { return now }), tg, c, []model.Service{svc}, obs)
	if len(out) != 1 || len(gaps) != 0 {
		t.Fatalf("out %v gaps %v", out, gaps)
	}
	var st model.PostgresStatus
	if err := out[0].Decode(&st); err != nil {
		t.Fatal(err)
	}
	if !st.InRecovery || st.Replication == nil || st.Replication.Receiver == nil || st.Replication.Receiver.Status != "streaming" ||
		*st.Replication.Receiver.ReplayDelaySeconds != 12.5 {
		t.Errorf("standby: %+v", st.Replication)
	}
}

func TestEnrichGaps(t *testing.T) {
	t.Parallel()
	pgx := func(name string, nets ...string) (model.Service, []model.Observation) {
		return docker(t, name, nil, nets...)
	}
	a, aObs := pgx("a-db", "10.0.0.2")
	b, bObs := pgx("b-db", "10.0.0.3")
	web := model.Service{ID: model.MustServiceID("srv", model.KindContainer, "web"), Name: "web", Kind: model.KindContainer, Type: "nginx"}
	svcs := []model.Service{a, b, web}
	obs := slices.Concat(aObs, bObs)

	tests := []struct {
		name    string
		srv     *fakeServer
		access  []model.PostgresAccess
		secrets connection.MemorySecrets
		answer  map[string]bool
		wantObs int
		want    []string
	}{
		{name: "no login configured", want: []string{"no login configured for a-db, b-db: add a postgres entry to target srv"}},
		{
			name: "secret missing", access: []model.PostgresAccess{{Service: "a-db", User: "causewalk", Password: "keyring://nope"}},
			want: []string{"a-db: secret not found in keyring: nope", "no login configured for b-db"},
		},
		{
			name: "wrong password", srv: &fakeServer{password: "right"}, answer: map[string]bool{"10.0.0.2:5432": true, "10.0.0.3:5432": true},
			access:  []model.PostgresAccess{{Service: "*", User: "causewalk", Password: "keyring://pg"}},
			secrets: connection.MemorySecrets{"pg": "wrong"},
			want:    []string{"a-db: password authentication failed for user causewalk", "b-db: password authentication failed for user causewalk"},
		},
		{
			name: "unreachable", access: []model.PostgresAccess{{Service: "a-db", User: "causewalk"}, {Service: "b-db", User: "causewalk"}},
			want: []string{"a-db: cannot reach PostgreSQL: 10.0.0.2:5432: dial tcp 10.0.0.2:5432: connection refused", "b-db: cannot reach"},
		},
		{
			name: "stats hidden", srv: &fakeServer{statsHidden: true}, answer: map[string]bool{"10.0.0.2:5432": true},
			access: []model.PostgresAccess{{Service: "a-db", User: "causewalk"}}, wantObs: 1,
			want: []string{"a-db: role causewalk cannot see other roles' sessions", "no login configured for b-db"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := tt.srv
			if srv == nil {
				srv = &fakeServer{}
			}
			c := &fakeConn{t: t, srv: srv, answer: tt.answer}
			secrets := tt.secrets
			if secrets == nil {
				secrets = connection.MemorySecrets{}
			}
			p := New(secrets, func() time.Time { return now })
			out, gaps := enrich(t, p, model.Target{Name: "srv", Postgres: tt.access}, c, svcs, obs)
			if len(out) != tt.wantObs {
				t.Errorf("observations: %d, want %d", len(out), tt.wantObs)
			}
			if len(gaps) != len(tt.want) {
				t.Fatalf("gaps: %+v\nwant: %q", gaps, tt.want)
			}
			for i, g := range gaps {
				if g.Provider != Name || g.Target != "srv" || !strings.Contains(g.Reason, tt.want[i]) {
					t.Errorf("gap %d: %+v\nwant reason containing %q", i, g, tt.want[i])
				}
				if r := security.String(g.Reason); r != g.Reason {
					t.Errorf("redaction garbles the gap text:\n%s\n%s", g.Reason, r)
				}
				if strings.Contains(g.Reason, "wrong") || strings.Contains(g.Reason, "right") {
					t.Errorf("gap leaks a password: %s", g.Reason)
				}
			}
		})
	}
}

func TestAccessFor(t *testing.T) {
	t.Parallel()
	svc := model.Service{Name: "shop-db-1", ComposeService: "db"}
	list := []model.PostgresAccess{{Service: "*", User: "any"}, {Service: "db", User: "compose"}, {Service: "shop-db-1", User: "name"}}
	for _, tt := range []struct {
		list []model.PostgresAccess
		want string
	}{
		{list, "name"}, {list[:2], "compose"}, {list[:1], "any"}, {nil, ""},
	} {
		a, ok := accessFor(tt.list, svc)
		if a.User != tt.want || ok != (tt.want != "") {
			t.Errorf("accessFor(%v) = %v %v, want %q", tt.list, a, ok, tt.want)
		}
	}
}

func TestCandidates(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		st   model.ContainerState
		nw   model.ContainerNetwork
		port uint16
		want string
	}{
		{name: "ip only", nw: model.ContainerNetwork{Networks: []model.NetworkAttachment{{IP: "172.18.0.3"}, {IP: "172.19.0.3"}}},
			want: "172.18.0.3:5432 172.19.0.3:5432"},
		{name: "published on all interfaces and loopback", st: model.ContainerState{Ports: []model.PortMapping{
			{ContainerPort: 5432, Protocol: "tcp", HostIP: "0.0.0.0", HostPort: 5433},
			{ContainerPort: 5432, Protocol: "tcp", HostIP: "::", HostPort: 5433},
			{ContainerPort: 5432, Protocol: "tcp", HostIP: "10.1.1.1", HostPort: 6000},
			{ContainerPort: 8080, Protocol: "tcp", HostPort: 8080},
			{ContainerPort: 5432, Protocol: "udp", HostPort: 9},
		}}, nw: model.ContainerNetwork{Networks: []model.NetworkAttachment{{IP: "172.18.0.3"}}},
			want: "127.0.0.1:5433 [::1]:5433 10.1.1.1:6000 172.18.0.3:5432"},
		{name: "host network, custom port", nw: model.ContainerNetwork{Mode: "host"}, port: 6432, want: "127.0.0.1:6432"},
		{name: "nothing", want: ""},
	}
	for _, tt := range tests {
		got := strings.Join(candidates(tt.st, tt.nw, tt.port), " ")
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestEnrichDeclared measures PostgreSQL declared with `causewalk service
// add` at its address; one without a login is a gap, one the endpoint check
// could not reach is left to endpoint.unreachable.
func TestEnrichDeclared(t *testing.T) {
	t.Parallel()
	srv := &fakeServer{password: "pw"}
	c := &fakeConn{t: t, srv: srv, answer: map[string]bool{"db.internal:5433": true}}
	tg := model.Target{Name: "srv",
		Services: []model.ServiceSpec{
			{Name: "billing", Type: "postgres", Address: "db.internal:5433"},
			{Name: "nologin", Type: "postgres", Address: "127.0.0.1:5432"},
			{Name: "down", Type: "postgres", Address: "127.0.0.1:5434"},
		},
		Postgres: []model.PostgresAccess{
			{Service: "billing", User: "causewalk", Password: "keyring://billing"},
			{Service: "down", User: "causewalk"},
		},
	}
	var svcs []model.Service
	var obs []model.Observation
	for _, sp := range tg.Services {
		id := model.MustServiceID("srv", model.KindEndpoint, sp.Name)
		svcs = append(svcs, model.Service{ID: id, Target: "srv", Name: sp.Name, Kind: model.KindEndpoint, Type: "postgres", TypeSource: model.TypeFromUser})
		o, err := model.NewObservation("srv", "endpoint", model.ObsEndpointCheck, id, now,
			model.EndpointCheck{Type: "postgres", Address: sp.Address, Reachable: sp.Name != "down"})
		if err != nil {
			t.Fatal(err)
		}
		obs = append(obs, o)
	}
	out, gaps := enrich(t, New(connection.MemorySecrets{"billing": "pw"}, func() time.Time { return now }), tg, c, svcs, obs)
	if len(out) != 1 || out[0].Service != "srv/endpoint/billing" {
		t.Fatalf("out %v", out)
	}
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "no login configured for nologin:") {
		t.Errorf("gaps %+v", gaps)
	}
	var st model.PostgresStatus
	if err := out[0].Decode(&st); err != nil || st.Address != "db.internal:5433" {
		t.Errorf("status %+v %v", st.Address, err)
	}
}
