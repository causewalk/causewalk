package docker_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker/dockertest"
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
		Labels: map[string]string{"com.docker.compose.project": "kfks", "stackdoctor.type": "spring-boot"},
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
		t.Error("non-compose/stackdoctor labels must not be copied")
	}

	obs, gaps, err := p.Collect(ctx, local, conn, svcs, discovery.CollectOptions{Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "disappeared") {
		t.Errorf("gaps = %+v, want one 'disappeared' gap for ghost", gaps)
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
	p := docker.New(envFor("unix:///nonexistent/stackdoctor-test.sock"), nil)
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
	if err == nil || !strings.Contains(err.Error(), "M1.3") {
		t.Fatalf("err = %v, want SSH-not-yet-supported error", err)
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
