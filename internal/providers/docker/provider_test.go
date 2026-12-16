package docker_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/docker"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

var fixedNow = time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)

func envFor(host string) connection.DockerEnv {
	return connection.DockerEnv{
		Getenv: func(k string) string {
			if k == "DOCKER_HOST" {
				return host
			}
			return ""
		},
		Home: "/home/u",
		FS:   fstest.MapFS{},
	}
}

var local = model.Target{Name: "local", Connection: model.ConnectionSpec{Type: model.ConnLocal}}

func TestProviderDiscoverAndCollect(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{
		ID: "aaa111", Name: "kfks-redis-1", Image: "redis:8-alpine", Status: "restarting", Restarts: 14, ExitCode: 1,
		Labels: map[string]string{"com.docker.compose.project": "kfks", "com.docker.compose.service": "redis", "secret.token": "s3cr3t"},
	})
	d.Add(dockertest.Fixture{
		ID: "bbb222", Name: "kfks-backend-1", Image: "my-company/backend:1.5.0", Status: "running", Health: "unhealthy",
		Labels: map[string]string{"com.docker.compose.project": "kfks", "causewalk.type": "spring-boot"},
		Ports: map[string][]map[string]string{
			"8080/tcp": {{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}},
			"9090/tcp": nil,
		},
	})
	d.Add(dockertest.Fixture{ID: "ccc333", Name: "batch", Image: "batch:1", Status: "exited", ExitCode: 137, OOMKilled: true})
	// Listed but gone before inspect.
	d.AddContainer(map[string]any{"Id": "ddd444" + strings.Repeat("0", 58), "Names": []string{"/ghost"}, "Image": "x", "State": "exited"}, nil)

	p := docker.New(envFor(d.Host()), func() time.Time { return fixedNow })
	defer p.Close()
	ctx := context.Background()
	conn := connection.NewLocal()

	ok, _, err := p.Applies(ctx, local, conn)
	if err != nil || !ok {
		t.Fatalf("Applies = %v, %v", ok, err)
	}
	svcs, gaps, err := p.Discover(ctx, local, conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 0 || len(svcs) != 4 {
		t.Fatalf("got %d services, gaps %v", len(svcs), gaps)
	}
	if svcs[0].ID != "local/container/batch" {
		t.Errorf("services not sorted: first is %s", svcs[0].ID)
	}
	redis := find(t, svcs, "kfks-redis-1")
	if redis.Project != "kfks" || redis.ComposeService != "redis" || redis.Image != "redis:8-alpine" ||
		redis.Type != "redis" || redis.TypeSource != model.TypeFromImage {
		t.Errorf("redis service = %+v", redis)
	}
	if _, leaked := redis.Labels["secret.token"]; leaked {
		t.Error("non-compose/causewalk labels must not be copied")
	}

	obs, gaps, err := p.Collect(ctx, local, conn, svcs, discovery.CollectOptions{Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "disappeared") {
		t.Errorf("gaps = %+v, want one 'disappeared' gap for ghost", gaps)
	}
	if len(gaps) == 1 {
		if _, _, name, _ := gaps[0].Service.Parts(); !strings.Contains(name, "ghost") {
			t.Errorf("gap service = %q, want the ghost container (the TUI explains missing logs with it)", gaps[0].Service)
		}
	}
	if obs[0].Kind != model.ObsDockerEngine {
		t.Fatalf("first observation = %s, want engine", obs[0].Kind)
	}
	var en model.DockerEngine
	if err := obs[0].Decode(&en); err != nil || en.Version != "27.4.0" || en.Source != "DOCKER_HOST" {
		t.Errorf("engine = %+v, %v", en, err)
	}

	states := map[model.ServiceID]model.ContainerState{}
	for _, o := range obs[1:] {
		if o.Kind != model.ObsContainerState {
			continue
		}
		var st model.ContainerState
		if err := o.Decode(&st); err != nil {
			t.Fatal(err)
		}
		if !o.At.Equal(fixedNow) {
			t.Errorf("observation time %v, want %v", o.At, fixedNow)
		}
		states[o.Service] = st
	}
	rs := states["local/container/kfks-redis-1"]
	if !rs.Restarting || rs.RestartCount != 14 || rs.RestartPolicy != "unless-stopped" || rs.FinishedAt != nil {
		t.Errorf("redis state = %+v", rs)
	}
	bs := states["local/container/kfks-backend-1"]
	if bs.Health != "unhealthy" || bs.FailingStreak != 3 || bs.LastProbeOutput != "curl: (7) Failed to connect to localhost port 8080" {
		t.Errorf("backend health = %+v", bs)
	}
	if len(bs.Ports) != 3 || bs.Ports[0].HostPort != 8080 || bs.Ports[2].ContainerPort != 9090 || bs.Ports[2].HostPort != 0 {
		t.Errorf("backend ports = %+v", bs.Ports)
	}
	if bs.StartedAt == nil || !bs.StartedAt.Equal(time.Date(2026, 12, 9, 8, 0, 0, 123456789, time.UTC)) {
		t.Errorf("started_at = %v", bs.StartedAt)
	}
	cs := states["local/container/batch"]
	if !cs.OOMKilled || cs.ExitCode != 137 || cs.Status != "exited" {
		t.Errorf("batch state = %+v", cs)
	}

	for _, req := range d.Requests() {
		if !strings.HasPrefix(req, "GET ") {
			t.Errorf("non-GET request sent to docker: %s", req)
		}
		if req != "GET /_ping" && !strings.HasPrefix(req, "GET /v1.47/") {
			t.Errorf("request not using negotiated API version: %s", req)
		}
	}
}

func TestProviderUnreachable(t *testing.T) {
	t.Parallel()
	p := docker.New(envFor("unix:///nonexistent/causewalk-test.sock"), nil)
	defer p.Close()
	_, _, err := p.Applies(context.Background(), local, connection.NewLocal())
	if !errors.Is(err, docker.ErrDaemonUnreachable) {
		t.Fatalf("err = %v, want ErrDaemonUnreachable", err)
	}
	if !strings.Contains(err.Error(), "is Docker running?") {
		t.Errorf("error is not actionable: %v", err)
	}
}

func TestProviderUnsupportedEndpoint(t *testing.T) {
	t.Parallel()
	p := docker.New(envFor("ssh://deploy@prod"), nil)
	defer p.Close()
	_, _, err := p.Applies(context.Background(), local, connection.NewLocal())
	if err == nil || !strings.Contains(err.Error(), "scan it as an SSH target") {
		t.Fatalf("err = %v, want a pointer to SSH targets", err)
	}
}

func find(t *testing.T, svcs []model.Service, name string) model.Service {
	t.Helper()
	for _, s := range svcs {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("service %s not found", name)
	return model.Service{}
}

func TestProviderLogsAndEvents(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "aaa111", Name: "redis", Image: "redis:8", Status: "restarting", Restarts: 3, ExitCode: 1})
	d.Add(dockertest.Fixture{ID: "bbb222", Name: "web", Image: "nginx:1", Status: "running", Health: "unhealthy",
		Files: map[string]string{"/etc/nginx/nginx.conf": "http { server { location / { proxy_pass http://app:3000; } } }"}})

	at := func(min int) time.Time { return fixedNow.Add(time.Duration(min) * time.Minute) }
	d.AddLogs("aaa111", false,
		dockertest.LogEntry{At: at(-90), Stream: "stdout", Text: "old line outside the window"},
		dockertest.LogEntry{At: at(-5), Stream: "stdout", Text: "Reading RDB base file on AOF loading..."},
		dockertest.LogEntry{At: at(-4), Stream: "stderr", Text: "Bad file format reading the append only file appendonly.aof.1.incr.aof"},
		dockertest.LogEntry{At: at(-3), Stream: "stderr", Text: strings.Repeat("x", 5000)},
	)
	d.AddLogs("bbb222", true, dockertest.LogEntry{At: at(-1), Stream: "stdout", Text: "upstream timed out (110: Connection timed out)"})
	d.AddEvent("aaa111", "die", at(-4), map[string]string{"exitCode": "1", "name": "redis"})
	d.AddEvent("aaa111", "restart", at(-4), nil)
	d.AddEvent("bbb222", "health_status: unhealthy", at(-2), nil)
	d.AddEvent("bbb222", "exec_start: curl -f localhost", at(-2), nil)        // noise, must be filtered
	d.AddEvent("aaa111", "die", at(-120), map[string]string{"exitCode": "0"}) // outside window

	p := docker.New(envFor(d.Host()), func() time.Time { return fixedNow })
	defer p.Close()
	ctx, conn := context.Background(), connection.NewLocal()
	svcs, _, err := p.Discover(ctx, local, conn)
	if err != nil {
		t.Fatal(err)
	}
	obs, gaps, err := p.Collect(ctx, local, conn, svcs, discovery.CollectOptions{Concurrency: 2, Window: 30 * time.Minute, LogTail: 2})
	if err != nil || len(gaps) != 0 {
		t.Fatalf("Collect: %v, gaps %+v", err, gaps)
	}

	logs := map[string]model.ContainerLogs{}
	events := map[string]model.ContainerEvents{}
	for _, o := range obs {
		switch o.Kind {
		case model.ObsContainerLogs:
			var l model.ContainerLogs
			if err := o.Decode(&l); err != nil {
				t.Fatal(err)
			}
			logs[string(o.Service)] = l
		case model.ObsContainerEvents:
			var e model.ContainerEvents
			if err := o.Decode(&e); err != nil {
				t.Fatal(err)
			}
			events[string(o.Service)] = e
		}
	}

	rl := logs["local/container/redis"]
	if len(rl.Lines) != 2 || !rl.Truncated || rl.Tail != 2 {
		t.Fatalf("redis logs: tail must keep the last 2 lines and mark truncation: %+v", rl)
	}
	if l := rl.Lines[0]; l.Stream != "stderr" || !strings.HasPrefix(l.Text, "Bad file format") || !l.At.Equal(at(-4)) {
		t.Errorf("demuxed line = %+v", l)
	}
	if l := rl.Lines[1]; len(l.Text) > 4096+len("…") || !strings.HasSuffix(l.Text, "…") {
		t.Errorf("long line not truncated: %d bytes", len(l.Text))
	}
	if wl := logs["local/container/web"]; len(wl.Lines) != 1 || wl.Lines[0].Text != "upstream timed out (110: Connection timed out)" || wl.Lines[0].Stream != "stdout" {
		t.Errorf("tty logs = %+v", wl)
	}

	re := events["local/container/redis"].Events
	if len(re) != 2 || re[0].Action != "die" || re[0].ExitCode == nil || *re[0].ExitCode != 1 || re[1].Action != "restart" {
		t.Errorf("redis events = %+v", re)
	}
	we := events["local/container/web"].Events
	if len(we) != 1 || we[0].Action != "health_status" || we[0].Health != "unhealthy" {
		t.Errorf("web events = %+v", we)
	}

	var sawLogsQuery, sawEventsQuery bool
	for _, req := range d.Requests() {
		if strings.Contains(req, "/logs?") {
			sawLogsQuery = strings.Contains(req, "tail=2") && strings.Contains(req, "timestamps=1") &&
				strings.Contains(req, "since="+strconv.FormatInt(at(-30).Unix(), 10))
		}
		if strings.Contains(req, "/events?") {
			sawEventsQuery = strings.Contains(req, "until="+strconv.FormatInt(fixedNow.Unix(), 10))
		}
	}
	if !sawLogsQuery || !sawEventsQuery {
		t.Errorf("logs/events not bounded by window and tail: %v", d.Requests())
	}
}

// On a busy host, healthcheck exec_* events overflow dockerd's 256-event replay
// buffer within minutes. Seen on a real server: zero lifecycle events in a 2h window.
// The observation must say the window is not covered instead of implying "nothing happened".
func TestProviderEventBufferOverflow(t *testing.T) {
	t.Parallel()
	at := func(sec int) time.Time { return fixedNow.Add(time.Duration(sec) * time.Second) }
	tests := []struct {
		name          string
		execEvents    int
		wantTruncated bool
		wantSince     time.Time
	}{
		{"buffer full", 300, true, at(-600 + 300 - 256)},
		// Exactly what a real server returned for a 2h window: 248 exec_* events, no lifecycle events.
		{"nearly full, seen in production", 248, true, at(-600)},
		{"quiet host", 20, false, fixedNow.Add(-2 * time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testEventCoverage(t, tt.execEvents, tt.wantTruncated, tt.wantSince)
		})
	}
}

func testEventCoverage(t *testing.T, execEvents int, wantTruncated bool, wantSince time.Time) {
	t.Helper()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "aaa111", Name: "kafka", Image: "apache/kafka:4.1.1", Status: "running", Health: "healthy", Restarts: 4})
	at := func(sec int) time.Time { return fixedNow.Add(time.Duration(sec) * time.Second) }
	for i := 0; i < execEvents; i++ {
		d.AddEvent("aaa111", "exec_start: /bin/sh -c healthcheck", at(-600+i), nil)
	}

	p := docker.New(envFor(d.Host()), func() time.Time { return fixedNow })
	defer p.Close()
	ctx, conn := context.Background(), connection.NewLocal()
	svcs, _, err := p.Discover(ctx, local, conn)
	if err != nil {
		t.Fatal(err)
	}
	obs, _, err := p.Collect(ctx, local, conn, svcs, discovery.CollectOptions{Concurrency: 1, Window: 2 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var ev model.ContainerEvents
	for _, o := range obs {
		if o.Kind == model.ObsContainerEvents {
			if err := o.Decode(&ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ev.Truncated != wantTruncated {
		t.Errorf("truncated = %v, want %v", ev.Truncated, wantTruncated)
	}
	if !ev.Since.Equal(wantSince) {
		t.Errorf("coverage since = %v, want %v (requested %v)", ev.Since, wantSince, fixedNow.Add(-2*time.Hour))
	}
	if len(ev.Events) != 0 {
		t.Errorf("exec_* noise must be filtered out, got %+v", ev.Events)
	}
	for _, req := range d.Requests() {
		if strings.Contains(req, "/events?") && strings.Contains(req, "event") && strings.Contains(req, "health_status") {
			t.Errorf("events must not be filtered server-side (raw count needed): %s", req)
		}
	}
}

// recordingConn runs no command; it records the PIDs asked for.
type recordingConn struct {
	connection.Conn
	pids []string
}

func (r *recordingConn) Run(_ context.Context, id connection.CommandID, args ...string) (connection.Result, error) {
	if id == connection.CmdProcNetTCP {
		r.pids = append(r.pids, args...)
	}
	return connection.Result{ExitCode: 2, Stderr: []byte("grep: no such file\n")}, nil
}

// Containers on the host network see the host's sockets: reading them would
// attribute the host's connections (docker-proxy, host services) to them.
func TestHostNetworkContainersGetNoObservedEdges(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "a1", Name: "api", Image: "acme/api:1", Status: "running", Pid: 4101})
	d.Add(dockertest.Fixture{ID: "b2", Name: "worker", Image: "acme/worker:1", Status: "running", Pid: 4102, NetworkMode: "host"})
	d.Add(dockertest.Fixture{ID: "c3", Name: "sidecar", Image: "acme/sidecar:1", Status: "running", Pid: 4103, NetworkMode: "container:a1"})

	p := docker.New(envFor(d.Host()), func() time.Time { return fixedNow })
	defer p.Close()
	conn := &recordingConn{Conn: connection.NewLocal()}
	ctx := context.Background()
	svcs, _, err := p.Discover(ctx, local, conn)
	if err != nil {
		t.Fatal(err)
	}
	_, gaps, err := p.Collect(ctx, local, conn, svcs, discovery.CollectOptions{Concurrency: 2, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(conn.pids, ",") != "4101" {
		t.Errorf("PIDs read = %v, want only the bridge container", conn.pids)
	}
	var found bool
	for _, g := range gaps {
		if g.Check == "connections" && strings.Contains(g.Reason, "2 containers share the host's") && strings.Contains(g.Reason, "sidecar, worker") {
			found = true
		}
	}
	if !found {
		t.Errorf("no shared-network gap in %+v", gaps)
	}
}
