package report

import (
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

func TestNoLogsReason(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	svc := func(kind model.ServiceKind, name string) model.Service {
		return model.Service{ID: model.MustServiceID("app", kind, name), Target: "app", Name: name, Kind: kind}
	}
	obs := func(t *testing.T, s model.Service, kind string, payload any) model.Observation {
		t.Helper()
		o, err := model.NewObservation("app", "docker", kind, s.ID, at, payload)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	web := svc(model.KindContainer, "web")
	host := svc(model.KindHost, "app")
	emptyLogs := model.ContainerLogs{Since: at.Add(-30 * time.Minute), Tail: 500}

	for _, tt := range []struct {
		name string
		s    model.Service
		r    func(t *testing.T) model.Report
		want string
	}{
		{"read failed", web, func(t *testing.T) model.Report {
			return model.Report{Gaps: []model.CapabilityGap{
				{Target: "app", Provider: "docker", Check: "logs other", Service: "x", Reason: "not this one"},
				{Target: "app", Provider: "docker", Check: "logs web", Service: web.ID, Reason: "configured logging driver does not support reading"},
			}}
		}, "The logs could not be read: configured logging driver does not support reading"},
		{"never started", web, func(t *testing.T) model.Report {
			return model.Report{Observations: []model.Observation{
				obs(t, web, model.ObsContainerState, model.ContainerState{Status: "created"}),
				obs(t, web, model.ObsContainerLogs, emptyLogs),
			}}
		}, "The container was created but never started"},
		{"quiet", web, func(t *testing.T) model.Report {
			return model.Report{Observations: []model.Observation{
				obs(t, web, model.ObsContainerState, model.ContainerState{Status: "running", Running: true}),
				obs(t, web, model.ObsContainerLogs, emptyLogs),
			}}
		}, "No output since Dec 16 08:30:00 (the scan window)."},
		{"target failed", web, func(t *testing.T) model.Report {
			return model.Report{Errors: []model.TargetError{{Target: "app", Stage: "collect", Message: "timeout"}}}
		}, "Collection on app failed (collect): timeout"},
		{"not collected", web, func(t *testing.T) model.Report { return model.Report{} }, "Logs were not collected for this service."},
		{"endpoint", svc(model.KindEndpoint, "health"), func(t *testing.T) model.Report { return model.Report{} }, "This kind of service has no logs"},
		{"journal unreadable", host, func(t *testing.T) model.Report {
			return model.Report{Gaps: []model.CapabilityGap{{Target: "app", Provider: "linux", Check: "journal", Reason: "journalctl not found"}}}
		}, "The journal could not be read: journalctl not found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := tt.r(t)
			r.Services = append(r.Services, tt.s)
			if got := NoLogsReason(r, tt.s, Style{}); !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want it to contain %q", got, tt.want)
			}
		})
	}
}
