package docker

import (
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Each leftover copy gets exactly one finding: a name conflict between two
// projects, or else an interrupted recreate.
func TestLeftoverOneFindingPerCopy(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	s := &diagnostics.Snapshot{State: map[model.ServiceID]diagnostics.Observed[model.ContainerState]{}}
	add := func(name, project string, running bool) model.ServiceID {
		id := model.MustServiceID("t", model.KindContainer, name)
		s.Services = append(s.Services, model.Service{ID: id, Target: "t", Name: name, Kind: model.KindContainer, Project: project})
		st := model.ContainerState{Status: "created"}
		if running {
			st = model.ContainerState{Status: "running", Running: true}
		}
		s.State[id] = diagnostics.Observed[model.ContainerState]{At: at, Data: st}
		return id
	}
	backend := add("kfk-backend", "reporting", true)
	copyOther := add("1d961014565a_kfk-backend", "api", false)
	add("web", "api", true)
	copySame := add("abcdef012345_web", "api", false)

	rules := map[string][]model.ServiceID{}
	for _, d := range []diagnostics.Detector{LeftoverContainer{}, ComposeNameConflict{}} {
		for _, f := range d.Detect(s) {
			rules[f.RuleID] = append(rules[f.RuleID], f.Services...)
			if f.Recommendation[0].Command == "" || strings.Contains(f.Recommendation[0].Command, diagnostics.PlaceholderContainer) {
				t.Errorf("%s: first step command not filled: %q", f.RuleID, f.Recommendation[0].Command)
			}
		}
	}
	if got := rules["docker.compose-name-conflict"]; len(got) != 2 || got[0] != backend || got[1] != copyOther {
		t.Errorf("conflict services = %v, want [%s %s]", got, backend, copyOther)
	}
	if got := rules["docker.leftover-container"]; len(got) != 1 || got[0] != copySame {
		t.Errorf("leftover services = %v, want [%s]", got, copySame)
	}
}
