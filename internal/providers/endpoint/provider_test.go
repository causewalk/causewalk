package endpoint

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

var now = time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)

// fakeConn maps the addresses a target would dial to local test servers and
// records what was dialed: checks must go through the target connection
// with the declared host:port, never resolved on this machine.
type fakeConn struct {
	mu     sync.Mutex
	routes map[string]string // declared addr → local listener; "hang" blocks until ctx ends
	dialed []string
}

func (f *fakeConn) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, addr)
	to, ok := f.routes[addr]
	f.mu.Unlock()
	switch {
	case !ok:
		return nil, fmt.Errorf("dial %s %s: connect: connection refused", network, addr)
	case strings.HasPrefix(to, "ssh:"):
		return nil, errors.New(to)
	case to == "hang":
		<-ctx.Done()
		return nil, ctx.Err()
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (f *fakeConn) Run(context.Context, connection.CommandID, ...string) (connection.Result, error) {
	return connection.Result{}, errors.New("no commands in this test")
}
func (f *fakeConn) Describe() connection.Info { return connection.Info{Type: "fake"} }
func (f *fakeConn) Close() error              { return nil }

func target(specs ...model.ServiceSpec) model.Target {
	return model.Target{Name: "srv", Connection: model.ConnectionSpec{Type: model.ConnLocal}, Services: specs}
}

func run(t *testing.T, p *Provider, tg model.Target, c connection.Conn) map[string]model.EndpointCheck {
	t.Helper()
	ctx := context.Background()
	ok, _, err := p.Applies(ctx, tg, c)
	if err != nil || !ok {
		t.Fatalf("Applies = %v, %v", ok, err)
	}
	svcs, _, err := p.Discover(ctx, tg, c)
	if err != nil {
		t.Fatal(err)
	}
	obs, gaps, err := p.Collect(ctx, tg, c, svcs, discovery.CollectOptions{Concurrency: 4})
	if err != nil || len(gaps) > 0 {
		t.Fatalf("Collect: %v %v", err, gaps)
	}
	out := map[string]model.EndpointCheck{}
	for _, o := range obs {
		var c model.EndpointCheck
		if err := o.Decode(&c); err != nil {
			t.Fatal(err)
		}
		_, _, name, _ := o.Service.Parts()
		out[name] = c
	}
	return out
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	p := New(func() time.Time { return now })
	if ok, _, _ := p.Applies(context.Background(), target(), &fakeConn{}); ok {
		t.Error("applies to a target without services")
	}
	svcs, _, err := p.Discover(context.Background(), target(
		model.ServiceSpec{Name: "db", Type: model.EndpointPostgres, Address: "127.0.0.1:5432"},
		model.ServiceSpec{Name: "api", Type: model.EndpointHTTP, URL: "http://127.0.0.1:8080/health"},
	), &fakeConn{})
	if err != nil {
		t.Fatal(err)
	}
	if len(svcs) != 2 || svcs[0].ID != "srv/endpoint/db" || svcs[0].Kind != model.KindEndpoint ||
		svcs[0].Type != "postgres" || svcs[0].TypeSource != model.TypeFromUser || svcs[1].Type != "http" {
		t.Errorf("services = %+v", svcs)
	}
}

func TestCollect(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var seen []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r)
		mu.Unlock()
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\n  \"status\": \"UP\"\n}"))
		case "/down":
			w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"DOWN","db":"` + strings.Repeat("x", 1000) + `"}`))
		case "/redirect":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0, 1, 2})
		}
	}))
	defer srv.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	local := strings.TrimPrefix(srv.URL, "http://")
	conn := &fakeConn{routes: map[string]string{
		"app.internal:8080": local, // resolved by the target, not here
		"127.0.0.1:5432":    tcp.Addr().String(),
		"10.0.0.9:6379":     "hang",
		"127.0.0.1:6399":    `ssh: rejected: connect failed ("Connection refused")`,
		"10.0.0.8:6379":     `ssh: rejected: connect failed (Connection timed out)`,
	}}
	p := New(func() time.Time { return now })
	p.timeout = 200 * time.Millisecond
	got := run(t, p, target(
		model.ServiceSpec{Name: "ok", Type: model.EndpointHTTP, URL: "http://app.internal:8080/ok"},
		model.ServiceSpec{Name: "down", Type: model.EndpointHTTP, URL: "http://app.internal:8080/down"},
		model.ServiceSpec{Name: "redirect", Type: model.EndpointHTTP, URL: "http://app.internal:8080/redirect"},
		model.ServiceSpec{Name: "binary", Type: model.EndpointHTTP, URL: "http://app.internal:8080/binary", ExpectStatus: []int{200}},
		model.ServiceSpec{Name: "gone", Type: model.EndpointHTTP, URL: "http://app.internal:9999/"},
		model.ServiceSpec{Name: "db", Type: model.EndpointPostgres, Address: "127.0.0.1:5432"},
		model.ServiceSpec{Name: "cache", Type: model.EndpointRedis, Address: "10.0.0.9:6379"},
		model.ServiceSpec{Name: "stopped", Type: model.EndpointRedis, Address: "127.0.0.1:6380"},
		model.ServiceSpec{Name: "ssh-refused", Type: model.EndpointRedis, Address: "127.0.0.1:6399"},
		model.ServiceSpec{Name: "ssh-timeout", Type: model.EndpointRedis, Address: "10.0.0.8:6379"},
	), conn)

	check := func(name string, ok bool, f func(model.EndpointCheck) bool) {
		t.Helper()
		c, found := got[name]
		if !found {
			t.Errorf("%s: no observation", name)
			return
		}
		if c.Reachable != ok || !f(c) {
			t.Errorf("%s: %+v (http %+v)", name, c, c.HTTP)
		}
	}
	check("ok", true, func(c model.EndpointCheck) bool {
		return c.HTTP.Status == 200 && c.HTTP.Healthy() && c.HTTP.Body == `{ "status": "UP" }`
	})
	check("down", true, func(c model.EndpointCheck) bool {
		return c.HTTP.Status == 503 && !c.HTTP.Healthy() && strings.HasPrefix(c.HTTP.Body, `{"status":"DOWN"`) &&
			len(c.HTTP.Body) <= bodyKeep+len("…") && strings.HasSuffix(c.HTTP.Body, "…")
	})
	check("redirect", true, func(c model.EndpointCheck) bool { return c.HTTP.Status == 302 && c.HTTP.Healthy() })
	check("binary", true, func(c model.EndpointCheck) bool { return c.HTTP.Body == "" && c.HTTP.ExpectStatus[0] == 200 })
	check("gone", false, func(c model.EndpointCheck) bool { return c.Error == "connection refused" && c.HTTP == nil })
	check("db", true, func(c model.EndpointCheck) bool { return c.Address == "127.0.0.1:5432" })
	check("cache", false, func(c model.EndpointCheck) bool { return c.Error == "timeout" })
	check("stopped", false, func(c model.EndpointCheck) bool { return c.Error == "connection refused" })
	check("ssh-refused", false, func(c model.EndpointCheck) bool { return c.Error == "connection refused" })
	check("ssh-timeout", false, func(c model.EndpointCheck) bool { return c.Error == "timeout" })

	// Redirects are not followed, and nothing identifying or secret is sent.
	for _, r := range seen {
		if r.URL.Path == "/login" {
			t.Error("followed a redirect")
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("User-Agent") != "causewalk" {
			t.Errorf("request %s %s headers %v", r.Method, r.URL, r.Header)
		}
	}
	for _, a := range conn.dialed {
		if strings.HasPrefix(a, "127.0.0.1:") && a != "127.0.0.1:5432" && a != "127.0.0.1:6380" && a != "127.0.0.1:6399" {
			t.Errorf("dialed %s: the URL host must be passed to the target as declared", a)
		}
	}
}

func TestSnippet(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("ğ", 400) // 2 bytes each: the cut must not split one
	s := snippet([]byte(long))
	if !strings.HasSuffix(s, "…") || !strings.HasPrefix(s, "ğğ") || strings.ContainsRune(s, '�') {
		t.Errorf("snippet = %q", s)
	}
	if got := snippet([]byte("a\n\n  b\tc")); got != "a b c" {
		t.Errorf("snippet = %q", got)
	}
}
