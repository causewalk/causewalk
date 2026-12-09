package graph

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestEnvReferences(t *testing.T) {
	t.Parallel()
	got := EnvReferences([]string{
		"SPRING_DATASOURCE_URL=jdbc:postgresql://primary:5432/kfks?sslmode=disable",
		"MONGO_URI=mongodb://admin:S3cret@mongo-0:27017,mongo-1:27017/app?replicaSet=rs0",
		"KAFKA_BOOTSTRAP_SERVERS=kafka:9092, kafka-2:9092",
		"REDIS_HOST=redis", "REDIS_PORT=6380",
		"AMQP=amqps://guest:guest@[fd00::5]:5671/vhost",
		"DB_PASSWORD=postgres://x:y@leak:5432/", // secret keys are skipped entirely
		"LOCAL_URL=http://localhost:8080/health",
		"SERVER_PORT=8080", "JAVA_OPTS=-Xmx1g -Dfoo=bar", "FEATURE_HOST=true", "EMPTY_HOST=",
		"NOT_A_PAIR",
	})
	want := []model.HostReference{
		{Kind: "env", Where: "AMQP", Scheme: "amqps", Host: "fd00::5", Port: 5671},
		{Kind: "env", Where: "KAFKA_BOOTSTRAP_SERVERS", Host: "kafka", Port: 9092},
		{Kind: "env", Where: "KAFKA_BOOTSTRAP_SERVERS", Host: "kafka-2", Port: 9092},
		{Kind: "env", Where: "MONGO_URI", Scheme: "mongodb", Host: "mongo-0", Port: 27017},
		{Kind: "env", Where: "MONGO_URI", Scheme: "mongodb", Host: "mongo-1", Port: 27017},
		{Kind: "env", Where: "REDIS_HOST", Host: "redis", Port: 6380},
		{Kind: "env", Where: "SPRING_DATASOURCE_URL", Scheme: "postgresql", Host: "primary", Port: 5432},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got:\n%+v\nwant:\n%+v", got, want)
	}
}

// netFixture builds services with network observations on target "t".
type netFixture struct {
	t    *testing.T
	svcs []model.Service
	obs  []model.Observation
}

func (f *netFixture) add(name, project, service, typ string, n model.ContainerNetwork, extra ...any) model.ServiceID {
	f.t.Helper()
	id, err := model.NewServiceID("t", model.KindContainer, name)
	if err != nil {
		f.t.Fatal(err)
	}
	f.svcs = append(f.svcs, model.Service{ID: id, Target: "t", Name: name, Kind: model.KindContainer, Project: project, ComposeService: service, Type: typ})
	f.observe(id, model.ObsContainerNetwork, n)
	for _, e := range extra {
		switch p := e.(type) {
		case model.ContainerConnections:
			f.observe(id, model.ObsContainerConnections, p)
		case model.ContainerState:
			f.observe(id, model.ObsContainerState, p)
		}
	}
	return id
}

func (f *netFixture) observe(id model.ServiceID, kind string, payload any) {
	o, err := model.NewObservation("t", "docker", kind, id, time.Time{}, payload)
	if err != nil {
		f.t.Fatal(err)
	}
	f.obs = append(f.obs, o)
}

func att(network, ip string, aliases ...string) []model.NetworkAttachment {
	return []model.NetworkAttachment{{Name: network, IP: ip, Gateway: "172.18.0.1", Aliases: aliases}}
}

func edgeSet(edges []model.Edge) []string {
	var out []string
	for _, e := range edges {
		_, _, from, _ := e.From.Parts()
		_, _, to, _ := e.To.Parts()
		out = append(out, from+"→"+to+" "+string(e.Source)+"/"+string(e.Confidence))
	}
	sort.Strings(out)
	return out
}

func TestInferReferencesAndObserved(t *testing.T) {
	t.Parallel()
	f := &netFixture{t: t}
	f.add("shop-redis-1", "shop", "redis", "redis", model.ContainerNetwork{Networks: att("shop_default", "172.18.0.3", "redis", "shop-redis-1"), ExposedPorts: []uint16{6379}},
		model.ContainerConnections{Listening: []uint16{6379}, Established: []model.TCPConnection{{Local: "172.18.0.3:6379", Remote: "172.18.0.6:41394"}}})
	// Another project also has a "redis": not on the backend's network, so no ambiguity.
	f.add("other-redis-1", "other", "redis", "redis", model.ContainerNetwork{Networks: att("other_default", "172.19.0.2", "redis")})
	f.add("shop-db-1", "shop", "db", "postgres", model.ContainerNetwork{Networks: att("shop_default", "172.18.0.2", "db")},
		model.ContainerState{Ports: []model.PortMapping{{ContainerPort: 5432, Protocol: "tcp", HostPort: 5433}}})
	f.add("shop-backend-1", "shop", "backend", "spring-boot", model.ContainerNetwork{
		Networks:   att("shop_default", "172.18.0.6", "backend"),
		References: []model.HostReference{{Kind: "env", Where: "REDIS_HOST", Host: "redis", Port: 6379}, {Kind: "env", Where: "PAYMENTS_URL", Host: "payments.example.com", Port: 443}},
	}, model.ContainerConnections{Listening: []uint16{8080}, Established: []model.TCPConnection{
		{Local: "172.18.0.6:41394", Remote: "172.18.0.3:6379"}, // to redis
		{Local: "172.18.0.6:8080", Remote: "172.18.0.7:50000"}, // accepted from nginx: not ours
		{Local: "172.18.0.6:40000", Remote: "172.18.0.1:5433"}, // via the gateway to a published port
		{Local: "127.0.0.1:40001", Remote: "127.0.0.1:9000"},   // loopback
	}})
	f.add("shop-nginx-1", "shop", "nginx", "nginx", model.ContainerNetwork{
		Networks:   att("shop_default", "172.18.0.7", "nginx"),
		References: []model.HostReference{{Kind: "nginx", Where: "upstream app in /etc/nginx/nginx.conf", Host: "backend", Port: 8080}},
	})
	edges, _ := Infer(f.svcs, f.obs, Options{})
	want := []string{
		"shop-backend-1→shop-db-1 tcp_observed/medium",
		"shop-backend-1→shop-redis-1 env_var/medium",
		"shop-backend-1→shop-redis-1 tcp_observed/medium",
		"shop-nginx-1→shop-backend-1 nginx_upstream/high",
	}
	if got := edgeSet(edges); !reflect.DeepEqual(got, want) {
		t.Errorf("edges:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, e := range edges {
		if e.Source == model.EdgeFromTCPObserved && strings.Contains(e.Evidence, "5433") && !strings.Contains(e.Evidence, "published port") {
			t.Errorf("gateway edge should say it used a published port: %s", e.Evidence)
		}
	}
}

func TestAmbiguousNameIsNotGuessed(t *testing.T) {
	t.Parallel()
	f := &netFixture{t: t}
	// Two projects' redis share one external network with the app.
	f.add("a-redis-1", "a", "redis", "redis", model.ContainerNetwork{Networks: att("shared", "10.0.0.2", "redis")})
	f.add("b-redis-1", "b", "redis", "redis", model.ContainerNetwork{Networks: att("shared", "10.0.0.3", "redis")})
	f.add("app", "", "", "", model.ContainerNetwork{Networks: att("shared", "10.0.0.4"),
		References: []model.HostReference{{Kind: "env", Where: "REDIS_HOST", Host: "redis"}, {Kind: "env", Where: "CACHE_ADDR", Host: "10.0.0.3", Port: 6379}}})
	edges, _ := Infer(f.svcs, f.obs, Options{})
	if got := edgeSet(edges); !reflect.DeepEqual(got, []string{"app→b-redis-1 env_var/medium"}) {
		t.Errorf("edges %v: the name is ambiguous, the IP is not", got)
	}
}

func TestWeakEdgesOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	f := &netFixture{t: t}
	f.add("db", "", "", "postgres", model.ContainerNetwork{Networks: att("backend_net", "10.1.0.2")})
	f.add("cache", "", "", "redis", model.ContainerNetwork{Networks: att("backend_net", "10.1.0.3")})
	f.add("api", "", "", "", model.ContainerNetwork{Networks: att("backend_net", "10.1.0.4"),
		References: []model.HostReference{{Kind: "env", Where: "DB_HOST", Host: "db"}}})
	f.add("worker", "", "", "", model.ContainerNetwork{Networks: att("bridge", "172.17.0.5")})
	f.add("db2", "", "", "postgres", model.ContainerNetwork{Networks: att("bridge", "172.17.0.6")})

	edges, _ := Infer(f.svcs, f.obs, Options{})
	if got := edgeSet(edges); !reflect.DeepEqual(got, []string{"api→db env_var/medium"}) {
		t.Errorf("without Weak: %v", got)
	}
	edges, _ = Infer(f.svcs, f.obs, Options{Weak: true})
	want := []string{"api→cache network/low", "api→db env_var/medium"} // no weak edge where a stronger one exists, none on the default bridge, none between backing services
	if got := edgeSet(edges); !reflect.DeepEqual(got, want) {
		t.Errorf("with Weak: %v, want %v", got, want)
	}
}

func TestReferencesWithoutNetworkDataFallBack(t *testing.T) {
	t.Parallel()
	f := &netFixture{t: t}
	f.add("p-db-1", "p", "db", "postgres", model.ContainerNetwork{})
	f.add("p-api-1", "p", "api", "", model.ContainerNetwork{References: []model.HostReference{{Kind: "env", Where: "DB_HOST", Host: "db"}}})
	edges, _ := Infer(f.svcs, f.obs, Options{})
	if got := edgeSet(edges); !reflect.DeepEqual(got, []string{"p-api-1→p-db-1 env_var/medium"}) {
		t.Errorf("edges %v", got)
	}
}
