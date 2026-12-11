package redis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/security"
)

const info7 = "# Server\r\nredis_version:7.2.5\r\nredis_mode:standalone\r\nuptime_in_seconds:7200\r\nserver_time_usec:1765357200000000\r\n" +
	"\r\n# Clients\r\nconnected_clients:3\r\nblocked_clients:1\r\n" +
	"\r\n# Memory\r\nused_memory:268396544\r\nmaxmemory:268435456\r\nmaxmemory_policy:noeviction\r\n" +
	"\r\n# Persistence\r\nloading:0\r\nrdb_changes_since_last_save:12\r\nrdb_last_save_time:1765356960\r\nrdb_last_bgsave_status:ok\r\n" +
	"aof_enabled:1\r\naof_last_bgrewrite_status:ok\r\naof_last_write_status:err\r\n" +
	"\r\n# Stats\r\nrejected_connections:4\r\nevicted_keys:0\r\nacl_access_denied_auth:214\r\n" +
	"\r\n# Replication\r\nrole:master\r\n"

// fakeRedis answers AUTH, INFO and ACL LOG and records every command.
type fakeRedis struct {
	password string // required password; "" means no auth
	info     string
	aclLog   string // raw RESP reply to ACL LOG; "" means a canned entry list

	mu       sync.Mutex
	commands [][]string
}

func (f *fakeRedis) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	authed := f.password == ""
	for {
		args, err := readCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.commands = append(f.commands, args)
		f.mu.Unlock()
		var reply string
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			pw := args[len(args)-1]
			switch {
			case f.password == "":
				reply = "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?\r\n"
			case pw == f.password:
				authed, reply = true, "+OK\r\n"
			default:
				reply = "-WRONGPASS invalid username-password pair or user is disabled.\r\n"
			}
		case "INFO":
			if !authed {
				reply = "-NOAUTH Authentication required.\r\n"
				break
			}
			reply = fmt.Sprintf("$%d\r\n%s\r\n", len(f.info), f.info)
		case "ACL":
			if f.aclLog != "" {
				reply = f.aclLog
				break
			}
			reply = "*2\r\n" +
				entry("count", 214, "reason", "auth", "context", "toplevel", "object", "AUTH", "username", "default",
					"age-seconds", "3.214", "client-info", "id=9 addr=172.18.0.7:51234 laddr=172.18.0.4:6379 fd=8") +
				entry("count", 1, "reason", "command", "context", "toplevel", "object", "get", "username", "app",
					"age-seconds", "5", "client-info", "id=10")
		default:
			reply = "-ERR unknown command\r\n"
		}
		if _, err := io.WriteString(c, reply); err != nil {
			return
		}
	}
}

// entry encodes an ACL LOG entry: field names and values, ints as integers.
func entry(kv ...any) string {
	out := fmt.Sprintf("*%d\r\n", len(kv))
	for _, v := range kv {
		switch x := v.(type) {
		case int:
			out += fmt.Sprintf(":%d\r\n", x)
		case string:
			out += fmt.Sprintf("$%d\r\n%s\r\n", len(x), x)
		}
	}
	return out
}

func readCommand(r *bufio.Reader) ([]string, error) {
	l, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "*")))
	if err != nil {
		return nil, err
	}
	args := make([]string, n)
	for i := range args {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(hdr, "$")))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, size+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:size])
	}
	return args, nil
}

type fakeConn struct {
	srv    *fakeRedis
	answer map[string]bool
}

func (f *fakeConn) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	if !f.answer[addr] {
		return nil, fmt.Errorf("dial %s %s: connection refused", network, addr)
	}
	client, server := net.Pipe()
	go f.srv.serve(server)
	return client, nil
}

func (f *fakeConn) Run(context.Context, connection.CommandID, ...string) (connection.Result, error) {
	return connection.Result{}, errors.New("no commands in this test")
}
func (f *fakeConn) Describe() connection.Info { return connection.Info{Type: "fake"} }
func (f *fakeConn) Close() error              { return nil }

var now = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

func container(t *testing.T, name, typ string, nets ...string) (model.Service, []model.Observation) {
	t.Helper()
	id := model.MustServiceID("srv", model.KindContainer, name)
	svc := model.Service{ID: id, Target: "srv", Name: name, Kind: model.KindContainer, Type: typ, TypeSource: model.TypeFromImage, ComposeService: "cache"}
	st, err := model.NewObservation("srv", "docker", model.ObsContainerState, id, now, model.ContainerState{Status: "running", Running: true})
	if err != nil {
		t.Fatal(err)
	}
	nw := model.ContainerNetwork{Mode: "bridge"}
	for _, ip := range nets {
		nw.Networks = append(nw.Networks, model.NetworkAttachment{Name: "app_default", IP: ip})
	}
	no, err := model.NewObservation("srv", "docker", model.ObsContainerNetwork, id, now, nw)
	if err != nil {
		t.Fatal(err)
	}
	return svc, []model.Observation{st, no}
}

func run(t *testing.T, srv *fakeRedis, access []model.RedisAccess, secrets connection.MemorySecrets) ([]model.Observation, []model.CapabilityGap) {
	t.Helper()
	svc, obs := container(t, "cache-1", "redis", "172.18.0.4")
	c := &fakeConn{srv: srv, answer: map[string]bool{"172.18.0.4:6379": true}}
	if secrets == nil {
		secrets = connection.MemorySecrets{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, gaps, err := New(secrets, func() time.Time { return now }).Enrich(ctx,
		model.Target{Name: "srv", Redis: access}, c, []model.Service{svc}, obs, discovery.CollectOptions{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	return out, gaps
}

func TestEnrichWithoutPassword(t *testing.T) {
	t.Parallel()
	srv := &fakeRedis{info: info7}
	out, gaps := run(t, srv, nil, nil)
	if len(gaps) != 0 || len(out) != 1 {
		t.Fatalf("out %v gaps %v", out, gaps)
	}
	var st model.RedisStatus
	if err := out[0].Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Address != "172.18.0.4:6379" || st.Version != "7.2.5" || st.Role != "master" || st.UsedMemory != 268396544 ||
		st.MaxMemory != 268435456 || st.MaxMemoryPolicy != "noeviction" || !st.AOFEnabled || st.AOFLastWriteStatus != "err" ||
		st.RejectedConnections != 4 || st.BlockedClients != 1 || st.AuthDenied == nil || *st.AuthDenied != 214 ||
		st.RDBLastSaveAgeSeconds == nil || *st.RDBLastSaveAgeSeconds != 240 {
		t.Errorf("status %+v", st)
	}
	if len(st.AuthFailures) != 1 || st.AuthFailures[0] != (model.RedisAuthFailure{Username: "default", Client: "172.18.0.7:51234", Count: 214, AgeSeconds: 3.214}) {
		t.Errorf("auth failures %+v", st.AuthFailures)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if got := fmt.Sprint(srv.commands); got != "[[INFO] [ACL LOG 32]]" {
		t.Errorf("commands sent: %s", got)
	}
}

func TestEnrichWithPassword(t *testing.T) {
	t.Parallel()
	srv := &fakeRedis{password: "R3dis-pw", info: info7}
	out, gaps := run(t, srv, []model.RedisAccess{{Service: "cache", User: "monitor", Password: "keyring://cache"}}, connection.MemorySecrets{"cache": "R3dis-pw"})
	if len(out) != 1 || len(gaps) != 0 {
		t.Fatalf("out %v gaps %v", out, gaps)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if got := fmt.Sprint(srv.commands); got != "[[AUTH monitor R3dis-pw] [INFO] [ACL LOG 32]]" {
		t.Errorf("commands sent: %s", got)
	}
}

func TestEnrichGaps(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		srv     *fakeRedis
		access  []model.RedisAccess
		secrets connection.MemorySecrets
		wantObs int
		want    string
	}{
		{name: "password required", srv: &fakeRedis{password: "x", info: info7}, want: "Redis requires authentication; add a redis entry with a keyring password to target srv"},
		{
			name: "wrong password", srv: &fakeRedis{password: "right-pw", info: info7},
			access: []model.RedisAccess{{Service: "*", Password: "keyring://c"}}, secrets: connection.MemorySecrets{"c": "wrong-pw"},
			want: "Redis rejected the login",
		},
		{
			name: "password set but none needed", srv: &fakeRedis{info: info7},
			access: []model.RedisAccess{{Service: "*", Password: "keyring://c"}}, secrets: connection.MemorySecrets{"c": "pw"},
			want: "remove password from the entry",
		},
		{name: "secret missing", srv: &fakeRedis{info: info7}, access: []model.RedisAccess{{Service: "cache-1", Password: "keyring://gone"}}, want: "secret not found in keyring: gone"},
		{
			name: "acl log denied", srv: &fakeRedis{info: info7, aclLog: "-NOPERM User monitor has no permissions to run the 'acl|log' command\r\n"},
			wantObs: 1, want: "ACL LOG not readable (NOPERM)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, gaps := run(t, tt.srv, tt.access, tt.secrets)
			if len(out) != tt.wantObs || len(gaps) != 1 || !strings.Contains(gaps[0].Reason, tt.want) || !strings.HasPrefix(gaps[0].Reason, "cache-1: ") {
				t.Fatalf("out %d gaps %+v, want %q", len(out), gaps, tt.want)
			}
			if r := security.String(gaps[0].Reason); r != gaps[0].Reason {
				t.Errorf("redaction garbles the gap text:\n%s\n%s", gaps[0].Reason, r)
			}
			for _, pw := range []string{"right-pw", "wrong-pw"} {
				if strings.Contains(gaps[0].Reason, pw) {
					t.Errorf("gap leaks a password: %s", gaps[0].Reason)
				}
			}
		})
	}
}

func TestOldRedisSkipsACLLog(t *testing.T) {
	t.Parallel()
	srv := &fakeRedis{info: "# Server\r\nredis_version:5.0.14\r\nuptime_in_seconds:10\r\n"}
	out, gaps := run(t, srv, nil, nil)
	if len(out) != 1 || len(gaps) != 0 {
		t.Fatalf("out %v gaps %v", out, gaps)
	}
	var st model.RedisStatus
	if err := out[0].Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.AuthFailures != nil || st.AuthDenied != nil {
		t.Errorf("Redis 5 has no ACL: %+v", st)
	}
	if got := fmt.Sprint(srv.commands); got != "[[INFO]]" {
		t.Errorf("commands sent: %s", got)
	}
}

func TestParseInfoValkey(t *testing.T) {
	t.Parallel()
	st := parseInfo("redis_version:7.2.4\nserver_mode:cluster\nvalkey_version:8.0.1\nloading:1\n")
	if st.Version != "8.0.1" || st.Mode != "cluster" || !st.Loading || st.RDBLastSaveAgeSeconds != nil {
		t.Errorf("%+v", st)
	}
}

func TestRESPLimits(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, reply, want string }{
		{"huge bulk", "$99999999\r\n", "bad bulk length"},
		{"huge array", "*99999\r\n", "bad array length"},
		{"too deep", "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n", "nested too deep"},
		{"unknown type", "~1\r\n", "unknown reply type"},
		{"error", "-ERR nope\r\n", "ERR nope"},
	} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			if _, err := readCommand(r); err == nil {
				_, _ = io.WriteString(server, tt.reply)
			}
		}()
		_, err := newClient(client, time.Second).do("INFO")
		client.Close()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.want)
		}
	}
}

// TestEnrichDeclared measures a Redis declared with `causewalk service add`
// at its address, and leaves one the endpoint check could not reach to
// endpoint.unreachable.
func TestEnrichDeclared(t *testing.T) {
	t.Parallel()
	srv := &fakeRedis{info: info7, password: "pw"}
	c := &fakeConn{srv: srv, answer: map[string]bool{"10.0.0.5:6380": true}}
	tg := model.Target{Name: "srv",
		Services: []model.ServiceSpec{
			{Name: "cache", Type: "redis", Address: "10.0.0.5:6380"},
			{Name: "down", Type: "redis", Address: "10.0.0.6:6379"},
		},
		Redis: []model.RedisAccess{{Service: "cache", Password: "keyring://cache"}},
	}
	var svcs []model.Service
	var obs []model.Observation
	for _, sp := range tg.Services {
		id := model.MustServiceID("srv", model.KindEndpoint, sp.Name)
		svcs = append(svcs, model.Service{ID: id, Target: "srv", Name: sp.Name, Kind: model.KindEndpoint, Type: "redis", TypeSource: model.TypeFromUser})
		o, err := model.NewObservation("srv", "endpoint", model.ObsEndpointCheck, id, now,
			model.EndpointCheck{Type: "redis", Address: sp.Address, Reachable: sp.Name == "cache"})
		if err != nil {
			t.Fatal(err)
		}
		obs = append(obs, o)
	}
	out, gaps, err := New(connection.MemorySecrets{"cache": "pw"}, func() time.Time { return now }).Enrich(context.Background(),
		tg, c, svcs, obs, discovery.CollectOptions{Concurrency: 1})
	if err != nil || len(gaps) != 0 || len(out) != 1 || out[0].Service != "srv/endpoint/cache" {
		t.Fatalf("out %v gaps %v err %v", out, gaps, err)
	}
	var st model.RedisStatus
	if err := out[0].Decode(&st); err != nil || st.Address != "10.0.0.5:6380" {
		t.Errorf("status %+v %v", st, err)
	}
}
