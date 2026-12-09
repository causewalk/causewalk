package graph

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func svc(target, project, service, name string, labels map[string]string) model.Service {
	return model.Service{
		ID: model.MustServiceID(target, model.KindContainer, name), Target: target, Name: name,
		Kind: model.KindContainer, Project: project, ComposeService: service, Labels: labels,
	}
}

func edgesString(es []model.Edge) string {
	var b strings.Builder
	for _, e := range es {
		fmt.Fprintf(&b, "%s -> %s [%s %s]\n", e.From, e.To, e.Source, e.Confidence)
	}
	return b.String()
}

func TestInferDeclared(t *testing.T) {
	t.Parallel()
	svcs := []model.Service{
		svc("t", "kfks", "backend", "kfks-backend-1", map[string]string{
			LabelComposeDependsOn: "redis:service_healthy:false,postgres:service_started:true",
			LabelDependsOn:        "kafka, legacy-db",
		}),
		svc("t", "kfks", "redis", "kfks-redis-1", nil),
		svc("t", "kfks", "postgres", "kfks-postgres-1", nil),
		svc("t", "kfks", "postgres", "kfks-postgres-2", nil), // replica
		svc("t", "kfks", "kafka", "kfks-kafka-1", nil),
		svc("t", "", "", "legacy-db", nil), // standalone, found by container name
		// Same names in another project and on another target must not be linked.
		svc("t", "other", "redis", "other-redis-1", nil),
		svc("u", "kfks", "redis", "u-redis-1", nil),
	}
	edges, unresolved := InferDeclared(svcs)
	want := `t/container/kfks-backend-1 -> t/container/kfks-kafka-1 [label high]
t/container/kfks-backend-1 -> t/container/kfks-postgres-1 [compose_depends_on high]
t/container/kfks-backend-1 -> t/container/kfks-postgres-2 [compose_depends_on high]
t/container/kfks-backend-1 -> t/container/kfks-redis-1 [compose_depends_on high]
t/container/kfks-backend-1 -> t/container/legacy-db [label high]
`
	if got := edgesString(edges); got != want {
		t.Errorf("edges:\n%s\nwant:\n%s", got, want)
	}
	if len(unresolved) != 0 {
		t.Errorf("unresolved = %v", unresolved)
	}
	if !strings.Contains(edges[3].Evidence, "backend depends_on redis (service_healthy)") {
		t.Errorf("evidence = %q", edges[3].Evidence)
	}
}

func TestInferDeclaredAmbiguousAndMissing(t *testing.T) {
	t.Parallel()
	svcs := []model.Service{
		// Standalone container naming a compose service that exists in two projects.
		svc("t", "", "", "tool", map[string]string{LabelDependsOn: "redis,ghost,tool"}),
		svc("t", "a", "redis", "a-redis-1", nil),
		svc("t", "b", "redis", "b-redis-1", nil),
	}
	edges, unresolved := InferDeclared(svcs)
	if len(edges) != 0 {
		t.Errorf("ambiguous name and self-dependency must not create edges:\n%s", edgesString(edges))
	}
	if len(unresolved) != 2 || unresolved[0].Name != "ghost" || unresolved[1].Name != "redis" ||
		unresolved[0].String() != `t/container/tool: stackdoctor.depends-on "ghost" not found` {
		t.Errorf("unresolved = %v", unresolved)
	}
}
