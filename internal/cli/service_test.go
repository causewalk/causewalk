package cli

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

func TestServiceAddListRemove(t *testing.T) {
	t.Parallel()
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	d := testDeps("")
	d.configPath = func() (string, error) { return cfg, nil }
	exec := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		c := newRootCmd(&out, &errOut, d)
		c.SetArgs(args)
		err := c.Execute()
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := exec(args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out
	}

	must("target", "add", "db1", "--ssh", "deploy@db1.example:2222")
	must("service", "add", "billing-db", "-t", "db1", "--type", "postgres", "--address", "127.0.0.1:5432",
		"--user", "causewalk", "--password", "keyring://billing-db")
	must("service", "add", "api", "-t", "db1", "--type", "http", "--url", "https://127.0.0.1:8443/health",
		"--expect-status", "200,204", "--tls-skip-verify")
	must("service", "add", "cache", "-t", "local", "--type", "redis", "--address", "127.0.0.1:6379")

	f, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db1, _ := f.Find("db1")
	if len(db1.Services) != 2 || len(db1.Postgres) != 1 || db1.Postgres[0].Service != "billing-db" ||
		db1.Postgres[0].Password != "keyring://billing-db" || db1.Services[1].ExpectStatus[1] != 204 || !db1.Services[1].TLSSkipVerify {
		t.Errorf("db1 = %+v", db1)
	}
	if l := f.LocalTarget(); len(l.Services) != 1 || l.Services[0].Name != "cache" || len(l.Redis) != 0 {
		t.Errorf("local = %+v", l)
	}

	list := must("service", "list")
	for _, want := range []string{"local   cache", "db1     billing-db  postgres  127.0.0.1:5432", "causewalk", "https://127.0.0.1:8443/health"} {
		if !strings.Contains(list, want) {
			t.Errorf("list misses %q:\n%s", want, list)
		}
	}

	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"service", "add", "x", "--type", "redis", "--address", "127.0.0.1:6379"}, "-t TARGET is required"},
		{[]string{"service", "add", "x", "-t", "nope", "--type", "redis", "--address", "127.0.0.1:6379"}, "no saved target named nope"},
		{[]string{"service", "add", "billing-db", "-t", "db1", "--type", "redis", "--address", "127.0.0.1:6379"}, "already has a service billing-db"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "mysql", "--address", "127.0.0.1:3306"}, "want postgres, redis, http"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "redis", "--address", "localhost"}, "want host:port"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "http", "--url", "ftp://h/"}, "want http:// or https://"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "http", "--url", "http://u:pw@h/"}, "credentials in URLs"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "http", "--url", "http://h/health?token=abcdef0123456789abcdef"}, "looks like it contains a secret"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "http", "--url", "http://h/", "--user", "a"}, "are for postgres and redis"},
		{[]string{"service", "add", "x", "-t", "db1", "--type", "postgres", "--address", "h:5432", "--user", "a", "--password", "plain"}, "keyring://"},
		{[]string{"service", "remove", "nope", "-t", "db1"}, "has no service nope"},
	} {
		if _, err := exec(tt.args...); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%v: error %v, want %q", tt.args, err, tt.want)
		}
	}

	must("service", "remove", "billing-db", "-t", "db1")
	f, _ = config.Load(cfg)
	db1, _ = f.Find("db1")
	if len(db1.Services) != 1 || len(db1.Postgres) != 0 {
		t.Errorf("after remove: %+v", db1)
	}
	b, _ := os.ReadFile(cfg)
	if strings.Contains(string(b), "billing") {
		t.Errorf("config still mentions the removed service:\n%s", b)
	}
}

// TestDiagnoseDeclaredServices declares services on this machine and checks
// them end to end: an HTTP health endpoint answering 503 and a closed port.
func TestDiagnoseDeclaredServices(t *testing.T) {
	t.Parallel()
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"DOWN","components":{"db":{"status":"DOWN"}}}`))
	}))
	defer health.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	cfg := filepath.Join(t.TempDir(), "config.yaml")
	yaml := "local:\n  services:\n" +
		"    - {name: api-health, type: http, url: " + health.URL + "/actuator/health}\n" +
		"    - {name: cache, type: redis, address: " + closedAddr + "}\n"
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	dk := dockertest.New(t)
	dk.Add(dockertest.Fixture{ID: "a1", Name: "web", Image: "nginx:1.27", Status: "running"})
	d := testDeps(dk.Host())
	d.configPath = func() (string, error) { return cfg, nil }

	var out, errOut bytes.Buffer
	code := runWith([]string{"diagnose", "-t", "local"}, &out, &errOut, d)
	text := out.String()
	if code != ExitOK {
		t.Fatalf("exit %d: %s\n%s", code, errOut.String(), text)
	}
	for _, want := range []string{
		"HTTP endpoint answers 503", "api-health (http)", `body: {"status":"DOWN"`,
		"Service not reachable", "cache (redis)", "connection refused",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}

	out.Reset()
	if code := runWith([]string{"scan", "-t", "local"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("scan exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Declared services (2)") || !strings.Contains(out.String(), "HTTP 503") {
		t.Errorf("scan output:\n%s", out.String())
	}
}
