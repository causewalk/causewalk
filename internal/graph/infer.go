package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Labels read for declared dependencies.
const (
	// LabelComposeDependsOn is set by Docker Compose v2 on every container:
	// "redis:service_started:false,postgres:service_healthy:true" (service:condition:restart).
	LabelComposeDependsOn = "com.docker.compose.depends_on"
	// LabelDependsOn lets users declare dependencies Compose does not know about:
	// "postgres,redis,kafka" (compose service names or container names).
	LabelDependsOn = "stackdoctor.depends-on"
)

// InferDeclared derives dependency edges from declarations on services:
// Compose depends_on and stackdoctor.depends-on labels. Names are resolved on the
// same target: first the same Compose project, then a unique Compose service name
// on the target, then a container name. A Compose service with several replicas
// yields one edge per replica. Unresolvable names are returned, not guessed.
func InferDeclared(svcs []model.Service) (edges []model.Edge, unresolved []Unresolved) {
	idx := newIndex(svcs)
	seen := map[string]bool{}
	add := func(e model.Edge) {
		k := string(e.From) + "|" + string(e.To) + "|" + string(e.Source)
		if e.From == e.To || seen[k] {
			return
		}
		seen[k] = true
		edges = append(edges, e)
	}

	for _, s := range svcs {
		for _, dep := range parseComposeDependsOn(s.Labels[LabelComposeDependsOn]) {
			targets := idx.resolve(s, dep.service)
			if len(targets) == 0 {
				unresolved = append(unresolved, Unresolved{From: s.ID, Name: dep.service, Via: "depends_on"})
			}
			for _, to := range targets {
				ev := fmt.Sprintf("%s depends_on %s", displayName(s), dep.service)
				if dep.condition != "" {
					ev += " (" + dep.condition + ")"
				}
				add(model.Edge{From: s.ID, To: to, Source: model.EdgeFromComposeDependsOn,
					Confidence: model.EdgeFromComposeDependsOn.DefaultConfidence(), Evidence: ev})
			}
		}
		for _, name := range splitList(s.Labels[LabelDependsOn]) {
			targets := idx.resolve(s, name)
			if len(targets) == 0 {
				unresolved = append(unresolved, Unresolved{From: s.ID, Name: name, Via: LabelDependsOn})
			}
			for _, to := range targets {
				add(model.Edge{From: s.ID, To: to, Source: model.EdgeFromLabel,
					Confidence: model.EdgeFromLabel.DefaultConfidence(),
					Evidence:   fmt.Sprintf("%s label %s=%s", displayName(s), LabelDependsOn, s.Labels[LabelDependsOn])})
			}
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Source < b.Source
	})
	sort.Slice(unresolved, func(i, j int) bool { return unresolved[i].String() < unresolved[j].String() })
	return edges, unresolved
}

// Unresolved is a declared dependency whose target service was not found, or
// whose name is ambiguous (same Compose service name in several projects).
type Unresolved struct {
	From model.ServiceID
	Name string
	Via  string // "depends_on" or the label name
}

func (u Unresolved) String() string {
	return fmt.Sprintf("%s: %s %q not found", u.From, u.Via, u.Name)
}

type composeDep struct{ service, condition string }

func parseComposeDependsOn(v string) []composeDep {
	var out []composeDep
	for _, item := range splitList(v) {
		parts := strings.Split(item, ":")
		d := composeDep{service: parts[0]}
		if len(parts) > 1 {
			d.condition = parts[1]
		}
		if d.service != "" {
			out = append(out, d)
		}
	}
	return out
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type index struct {
	byProjectService map[string][]model.ServiceID // target|project|service
	byTargetService  map[string][]model.ServiceID // target|service (may span projects)
	byTargetName     map[string]model.ServiceID   // target|container name
	projectOf        map[model.ServiceID]string
}

func newIndex(svcs []model.Service) index {
	idx := index{
		byProjectService: map[string][]model.ServiceID{},
		byTargetService:  map[string][]model.ServiceID{},
		byTargetName:     map[string]model.ServiceID{},
		projectOf:        map[model.ServiceID]string{},
	}
	for _, s := range svcs {
		if s.ComposeService != "" {
			k := s.Target + "|" + s.Project + "|" + s.ComposeService
			idx.byProjectService[k] = append(idx.byProjectService[k], s.ID)
			kt := s.Target + "|" + s.ComposeService
			idx.byTargetService[kt] = append(idx.byTargetService[kt], s.ID)
		}
		idx.byTargetName[s.Target+"|"+s.Name] = s.ID
		idx.projectOf[s.ID] = s.Project
	}
	return idx
}

func (idx index) resolve(from model.Service, name string) []model.ServiceID {
	if from.Project != "" {
		if ids := idx.byProjectService[from.Target+"|"+from.Project+"|"+name]; len(ids) > 0 {
			return ids
		}
	}
	if ids := idx.byTargetService[from.Target+"|"+name]; len(ids) > 0 && idx.sameProject(ids) {
		return ids
	}
	if id, ok := idx.byTargetName[from.Target+"|"+name]; ok {
		return []model.ServiceID{id}
	}
	return nil
}

// sameProject reports whether ids all belong to one Compose project; a service name
// shared by several projects is ambiguous and must not be guessed.
func (idx index) sameProject(ids []model.ServiceID) bool {
	for _, id := range ids[1:] {
		if idx.projectOf[id] != idx.projectOf[ids[0]] {
			return false
		}
	}
	return true
}

func displayName(s model.Service) string {
	if s.ComposeService != "" {
		return s.ComposeService
	}
	return s.Name
}
