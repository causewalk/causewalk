package docker_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/docker"
	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

func TestFollowLogs(t *testing.T) {
	t.Parallel()
	at := fixedNow.Add(time.Minute)
	for _, tty := range []bool{false, true} {
		t.Run(map[bool]string{false: "multiplexed", true: "tty"}[tty], func(t *testing.T) {
			t.Parallel()
			d := dockertest.New(t)
			d.Add(dockertest.Fixture{ID: "aaa111", Name: "shop-api-1", Image: "api:1", Status: "running"})
			// Lines from before the follow must not be replayed (tail=0).
			d.AddLogs("aaa111", tty, dockertest.LogEntry{At: fixedNow, Stream: "stdout", Text: "old line"})
			d.Emit("shop-api-1",
				dockertest.LogEntry{At: at, Stream: "stdout", Text: "GET /health 200"},
				dockertest.LogEntry{At: at, Stream: "stderr", Text: "upstream timed out"},
			)
			d.EndFollow("shop-api-1") // the container stops: the stream ends

			p := docker.New(envFor(d.Host()), nil)
			defer p.Close()
			svc := model.Service{ID: "local/container/shop-api-1", Target: "local", Name: "shop-api-1", Kind: model.KindContainer}
			var got []model.LogLine
			err := p.FollowLogs(context.Background(), local, connection.NewLocal(), svc, func(l model.LogLine) { got = append(got, l) })
			if err != nil {
				t.Fatal(err)
			}
			wantStderr := "stderr"
			if tty {
				wantStderr = "stdout" // a TTY merges the streams
			}
			want := []model.LogLine{
				{At: at, Stream: "stdout", Text: "GET /health 200"},
				{At: at, Stream: wantStderr, Text: "upstream timed out"},
			}
			if len(got) != len(want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			for i := range want {
				if !got[i].At.Equal(want[i].At) || got[i].Stream != want[i].Stream || got[i].Text != want[i].Text {
					t.Errorf("line %d = %+v, want %+v", i, got[i], want[i])
				}
			}
			var follow string
			for _, r := range d.Requests() {
				if strings.Contains(r, "/logs?") {
					follow = r
				}
			}
			for _, part := range []string{"GET ", "/containers/shop-api-1/logs?", "follow=1", "tail=0", "timestamps=1"} {
				if !strings.Contains(follow, part) {
					t.Errorf("follow request %q lacks %q", follow, part)
				}
			}
		})
	}
}

func TestFollowLogsCancel(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	d.Add(dockertest.Fixture{ID: "aaa111", Name: "api", Image: "api:1", Status: "running"})
	d.Emit("api", dockertest.LogEntry{At: fixedNow, Stream: "stdout", Text: "first"})

	p := docker.New(envFor(d.Host()), nil)
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	svc := model.Service{ID: "local/container/api", Target: "local", Name: "api", Kind: model.KindContainer}
	// The stream stays open; cancelling after the first line is a normal end.
	err := p.FollowLogs(ctx, local, connection.NewLocal(), svc, func(model.LogLine) { cancel() })
	if err != nil {
		t.Fatalf("cancelled follow = %v, want nil", err)
	}
}

func TestFollowLogsErrors(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	p := docker.New(envFor(d.Host()), nil)
	defer p.Close()
	ctx, conn := context.Background(), connection.NewLocal()
	emit := func(model.LogLine) { t.Error("no line expected") }

	host := model.Service{ID: "local/host/local", Target: "local", Name: "local", Kind: model.KindHost}
	if err := p.FollowLogs(ctx, local, conn, host, emit); !errors.Is(err, discovery.ErrFollowUnsupported) {
		t.Errorf("host service: %v, want ErrFollowUnsupported", err)
	}
	other := model.Service{ID: "prod/container/api", Target: "prod", Name: "api", Kind: model.KindContainer}
	if err := p.FollowLogs(ctx, local, conn, other, emit); !errors.Is(err, discovery.ErrFollowUnsupported) {
		t.Errorf("service of another target: %v, want ErrFollowUnsupported", err)
	}
	d.Add(dockertest.Fixture{ID: "eee555", Name: "backend", Image: "api:1", Status: "exited", ExitCode: 1})
	stopped := model.Service{ID: "local/container/backend", Target: "local", Name: "backend", Kind: model.KindContainer}
	err := p.FollowLogs(ctx, local, conn, stopped, emit)
	var nr *docker.NotRunningError
	if !errors.As(err, &nr) || err.Error() != "backend is not running (exited, exit code 1)" {
		t.Errorf("stopped container: %v, want NotRunningError", err)
	}
	gone := model.Service{ID: "local/container/gone", Target: "local", Name: "gone", Kind: model.KindContainer}
	if err := p.FollowLogs(ctx, local, conn, gone, emit); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("removed container: %v, want a 404 error", err)
	}
}

// A new connection to a target replaces the cached client: one dialing
// through a closed SSH connection would fail every later request.
func TestSessionFollowsConnection(t *testing.T) {
	t.Parallel()
	d := dockertest.New(t)
	p := docker.New(envFor(d.Host()), nil)
	defer p.Close()
	ctx := context.Background()
	for range 2 {
		if ok, _, err := p.Applies(ctx, local, connection.NewLocal()); err != nil || !ok {
			t.Fatalf("Applies = %v, %v", ok, err)
		}
	}
	pings := 0
	for _, r := range d.Requests() {
		if strings.HasSuffix(r, "/_ping") {
			pings++
		}
	}
	if pings != 2 {
		t.Errorf("%d pings, want one per connection (2)", pings)
	}
}
