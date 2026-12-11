package engine

import (
	"context"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

func TestPending(t *testing.T) {
	t.Parallel()
	var r model.Report
	add := func(name string, st model.ContainerState) {
		id := model.MustServiceID("srv", model.KindContainer, name)
		r.Services = append(r.Services, model.Service{ID: id, Target: "srv", Name: name, Kind: model.KindContainer})
		o, err := model.NewObservation("srv", "docker", model.ObsContainerState, id, time.Unix(0, 0), st)
		if err != nil {
			t.Fatal(err)
		}
		r.Observations = append(r.Observations, o)
	}
	add("ok", model.ContainerState{Status: "running", Running: true, Health: "healthy"})
	add("no-check", model.ContainerState{Status: "running", Running: true})
	add("job", model.ContainerState{Status: "exited", ExitCode: 0})
	add("crashed", model.ContainerState{Status: "exited", ExitCode: 1})                      // a finding, not pending
	add("sick", model.ContainerState{Status: "running", Running: true, Health: "unhealthy"}) // a finding, not pending
	add("booting", model.ContainerState{Status: "running", Running: true, Health: "starting"})
	add("looping", model.ContainerState{Status: "restarting", Restarting: true})
	add("new", model.ContainerState{Status: "created"})

	got := Pending(r)
	want := []string{"booting: health check starting", "looping: restarting", "new: created, not started"}
	if len(got) != len(want) {
		t.Fatalf("Pending = %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Pending[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestVerifyRejectsBadOptions(t *testing.T) {
	t.Parallel()
	e := New("test", nil)
	if _, err := e.Verify(context.Background(), ScanRequest{}, VerifyOptions{Timeout: 0, Interval: time.Second}); err == nil {
		t.Error("accepted a zero timeout")
	}
}
