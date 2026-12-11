package kubernetes_test

import (
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/graph"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/providers/kubernetes"
)

var now = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// fakeConn answers allowlisted commands by their full argv.
type fakeConn struct {
	out     map[string]connection.Result
	missing bool
	mu      sync.Mutex
	ran     []string
}

func (f *fakeConn) Run(_ context.Context, id connection.CommandID, args ...string) (connection.Result, error) {
	argv, err := connection.CommandArgv(id, args...)
	if err != nil {
		return connection.Result{}, err
	}
	if f.missing {
		return connection.Result{}, connection.ErrCommandNotFound
	}
	line := strings.Join(argv, " ")
	f.mu.Lock()
	f.ran = append(f.ran, line)
	f.mu.Unlock()
	best := ""
	for prefix := range f.out {
		if strings.HasPrefix(line, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	if best != "" {
		return f.out[best], nil
	}
	return connection.Result{ExitCode: 1, Stderr: []byte("error: unexpected command " + line)}, nil
}

func (f *fakeConn) DialContext(context.Context, string, string) (net.Conn, error) { return nil, nil }
func (f *fakeConn) Describe() connection.Info                                     { return connection.Info{Type: "fake"} }
func (f *fakeConn) Close() error                                                  { return nil }

func target(k *model.KubernetesAccess) model.Target {
	return model.Target{Name: "prod-k8s", Connection: model.ConnectionSpec{Type: model.ConnLocal}, Kubernetes: k}
}

func clusterJSON(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/cluster.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const getAll = "kubectl --context=prod --request-timeout=20s get " + connection.KubeResources + " --all-namespaces"

func run(t *testing.T, c *fakeConn, k *model.KubernetesAccess) ([]model.Service, []model.Observation, []model.CapabilityGap, error) {
	t.Helper()
	p := kubernetes.New(func() time.Time { return now })
	tg := target(k)
	ok, _, err := p.Applies(context.Background(), tg, c)
	if err != nil || !ok {
		t.Fatalf("applies %v %v", ok, err)
	}
	svcs, gaps, err := p.Discover(context.Background(), tg, c)
	if err != nil {
		return nil, nil, gaps, err
	}
	obs, cgaps, err := p.Collect(context.Background(), tg, c, svcs, discovery.CollectOptions{Concurrency: 4, Window: 30 * time.Minute, LogTail: 100})
	if err != nil {
		t.Fatal(err)
	}
	return svcs, obs, append(gaps, cgaps...), nil
}

func TestClusterScan(t *testing.T) {
	t.Parallel()
	c := &fakeConn{out: map[string]connection.Result{
		getAll: {Stdout: clusterJSON(t)},
		"kubectl --context=prod --request-timeout=20s --namespace=shop logs api-7d4b9c6f5-x2x9z --container=api --timestamps --previous": {
			Stdout: []byte("2026-12-10T08:55:19.500Z org.postgresql.util.PSQLException: Connection to postgres.shop.svc.cluster.local:5432 refused.\n")},
		"kubectl --context=prod --request-timeout=20s --namespace=shop logs postgres-0 --container=postgres --timestamps --previous": {
			Stdout: []byte("2026-12-10T08:56:30.000Z LOG:  database system is ready to accept connections\n")},
		"kubectl --context=prod --request-timeout=20s --namespace=shop logs": {
			Stdout: []byte("2026-12-10T08:58:00.000Z started\n")},
	}}
	svcs, obs, gaps, err := run(t, c, &model.KubernetesAccess{Context: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range svcs {
		ids = append(ids, string(s.ID)+"="+s.Type)
	}
	want := "prod-k8s/workload/shop.api=unknown prod-k8s/workload/shop.debug=unknown prod-k8s/workload/shop.migrate=unknown prod-k8s/workload/shop.postgres=postgres"
	if got := strings.Join(ids, " "); got != want {
		t.Errorf("services:\n%s\nwant\n%s", got, want)
	}
	if len(gaps) != 0 {
		t.Errorf("gaps %v", gaps)
	}

	// The api workload groups both pods, gets the window's events (also of a
	// replaced pod, matched by name) and a dependency on postgres through the
	// headless Service, from DATABASE_URL only (redis and payments have no Service).
	var api model.K8sWorkload
	for _, o := range obs {
		if o.Kind == model.ObsK8sWorkload && o.Service == "prod-k8s/workload/shop.api" {
			if err := o.Decode(&api); err != nil {
				t.Fatal(err)
			}
		}
	}
	if api.Kind != "Deployment" || len(api.Pods) != 2 || *api.Desired != 2 || *api.Available != 1 {
		t.Fatalf("api workload %+v", api)
	}
	if len(api.Events) != 2 || api.Events[0].Reason != "Killing" || api.Events[1].Reason != "BackOff" {
		t.Errorf("api events %+v", api.Events)
	}
	if len(api.Dependencies) != 1 || api.Dependencies[0].To != "prod-k8s/workload/shop.postgres" ||
		api.Dependencies[0].Via != "shop/postgres" || api.Dependencies[0].Port != 5432 {
		t.Errorf("dependencies %+v", api.Dependencies)
	}
	if c := api.Pods[0].Containers[0]; c.MemoryLimit != "512Mi" || !slices.Equal(c.Probes, []string{"liveness", "readiness"}) {
		t.Errorf("container %+v", c)
	}
	for _, o := range obs {
		if strings.Contains(string(o.Data), "s3cr3t") {
			t.Errorf("env value leaked into %s", o.Kind)
		}
	}

	// Logs: current and previous instance of the restarted containers, both
	// api pods (2 per workload), nothing for the succeeded job.
	for _, l := range c.ran {
		if strings.Contains(l, "migrate") {
			t.Errorf("succeeded pod read: %s", l)
		}
	}
	var prev int
	for _, l := range c.ran {
		if strings.Contains(l, "--previous") {
			prev++
		}
	}
	if prev != 2 {
		t.Errorf("previous-instance reads %d, want 2:\n%s", prev, strings.Join(c.ran, "\n"))
	}

	// Edges and detectors over what the provider collected.
	edges, _ := graph.Infer(svcs, obs, graph.Options{})
	if len(edges) != 1 || edges[0].From != "prod-k8s/workload/shop.api" || !strings.Contains(edges[0].Evidence, "env DATABASE_URL of container api") {
		t.Errorf("edges %+v", edges)
	}
	eng, err := diagnostics.New(nil, kubernetes.Detectors()...)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range eng.Diagnose(diagnostics.Input{Services: svcs, Observations: obs, Edges: edges}) {
		_, _, n, _ := f.Services[0].Parts()
		got = append(got, f.RuleID+"@"+n)
	}
	slices.Sort(got)
	want = "kubernetes.crash-loop@shop.api kubernetes.crash-loop@shop.postgres kubernetes.oom-killed@shop.postgres " +
		"kubernetes.replicas-unavailable@shop.api kubernetes.replicas-unavailable@shop.postgres"
	if strings.Join(got, " ") != want {
		t.Errorf("findings:\n%s\nwant\n%s", strings.Join(got, " "), want)
	}
}

func TestClusterErrors(t *testing.T) {
	t.Parallel()
	ns := func(n string) string {
		return "kubectl --context=prod --request-timeout=20s get " + connection.KubeResources + " --namespace=" + n
	}
	tests := []struct {
		name    string
		conn    *fakeConn
		k       *model.KubernetesAccess
		wantErr string
		wantGap string
	}{
		{"kubectl missing", &fakeConn{missing: true}, &model.KubernetesAccess{Context: "prod"}, "kubectl not found", ""},
		{"unknown context", &fakeConn{out: map[string]connection.Result{getAll: {ExitCode: 1,
			Stderr: []byte(`error: context was not found for specified context: prod`)}}}, &model.KubernetesAccess{Context: "prod"}, `kube context "prod" not found`, ""},
		{"expired credentials", &fakeConn{out: map[string]connection.Result{getAll: {ExitCode: 1,
			Stderr: []byte("E1210 09:00:00.000000 memcache.go:265] couldn't get current server API group list: the server has asked for the client to provide credentials\nerror: You must be logged in to the server (Unauthorized)")}}},
			&model.KubernetesAccess{Context: "prod"}, "could not authenticate", ""},
		{"unreachable", &fakeConn{out: map[string]connection.Result{getAll: {ExitCode: 1,
			Stderr: []byte("Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout")}}}, &model.KubernetesAccess{Context: "prod"}, "cannot reach the API server", ""},
		{"one namespace forbidden", &fakeConn{out: map[string]connection.Result{
			ns("shop"):     {Stdout: clusterJSON(t)},
			ns("payments"): {ExitCode: 1, Stderr: []byte(`Error from server (Forbidden): pods is forbidden: User "dev" cannot list resource "pods" in API group "" in the namespace "payments"`)},
			"kubectl --context=prod --request-timeout=20s --namespace=shop logs": {Stdout: []byte("")},
		}}, &model.KubernetesAccess{Context: "prod", Namespaces: []string{"shop", "payments"}}, "", "namespace payments: not allowed by RBAC"},
		{"events forbidden", &fakeConn{out: map[string]connection.Result{
			getAll: {Stdout: clusterJSON(t), ExitCode: 1, Stderr: []byte(`Error from server (Forbidden): events is forbidden: User "dev" cannot list resource "events" in API group "" at the cluster scope`)},
			"kubectl --context=prod --request-timeout=20s --namespace=shop logs": {Stdout: []byte("")},
		}}, &model.KubernetesAccess{Context: "prod"}, "", "all namespaces: not allowed by RBAC"},
		{"too large", &fakeConn{out: map[string]connection.Result{getAll: {Stdout: []byte(`{"kind":"List","items":[`), Truncated: true}}},
			&model.KubernetesAccess{Context: "prod"}, "", "exceed 32 MiB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, _, gaps, err := run(t, tt.conn, tt.k)
			switch {
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("err %v, want %q", err, tt.wantErr)
			case tt.wantErr == "" && err != nil:
				t.Errorf("err %v", err)
			}
			if tt.wantGap != "" && !slices.ContainsFunc(gaps, func(g model.CapabilityGap) bool { return strings.Contains(g.Reason, tt.wantGap) }) {
				t.Errorf("gaps %+v, want %q", gaps, tt.wantGap)
			}
		})
	}
}

func TestNotAKubernetesTarget(t *testing.T) {
	t.Parallel()
	p := kubernetes.New(nil)
	ok, gaps, err := p.Applies(context.Background(), target(nil), &fakeConn{})
	if ok || gaps != nil || err != nil {
		t.Errorf("applies %v %v %v", ok, gaps, err)
	}
}
