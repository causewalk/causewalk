package discovery

import (
	"regexp"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// TypeUnknown is the service type when nothing identifies the technology.
const TypeUnknown = "unknown"

// LabelType lets users declare the type of custom images (docker label stackdoctor.type).
const LabelType = "stackdoctor.type"

var typePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// imageTypes maps image repositories to service types. Keys are either a full
// repository path ("apache/kafka") or a bare name, which matches the last path
// component of any repository ("postgres" matches "library/postgres" and
// "registry.example.com/team/postgres").
var imageTypes = map[string]string{
	// Relational databases
	"postgres": "postgres", "postgresql": "postgres", "postgis/postgis": "postgres",
	"timescale/timescaledb": "postgres", "timescale/timescaledb-ha": "postgres",
	"mysql": "mysql", "mysql-server": "mysql", "percona": "mysql", "mariadb": "mariadb",
	"mssql/server": "mssql",
	// Key-value, cache, document, search
	"redis": "redis", "redis-stack": "redis", "redis-stack-server": "redis", "valkey": "valkey",
	"keydb": "redis", "memcached": "memcached",
	"mongo": "mongodb", "mongodb": "mongodb", "mongodb-community-server": "mongodb",
	"elasticsearch": "elasticsearch", "opensearch": "opensearch",
	"cassandra": "cassandra", "clickhouse-server": "clickhouse", "clickhouse/clickhouse-server": "clickhouse",
	// Messaging
	"apache/kafka": "kafka", "apache/kafka-native": "kafka", "kafka": "kafka",
	"confluentinc/cp-kafka": "kafka", "confluentinc/cp-server": "kafka",
	"confluentinc/cp-zookeeper": "zookeeper", "zookeeper": "zookeeper",
	"rabbitmq": "rabbitmq", "nats": "nats", "redpandadata/redpanda": "kafka",
	// Proxies and web servers
	"nginx": "nginx", "nginxinc/nginx-unprivileged": "nginx", "openresty/openresty": "nginx",
	"httpd": "apache", "traefik": "traefik", "haproxy": "haproxy", "caddy": "caddy", "envoyproxy/envoy": "envoy",
	// Harbor ships stock technologies under its own names; type them by what they are
	// so postgres/redis/nginx rules apply. Other goharbor/* images are "harbor".
	"goharbor/harbor-db": "postgres", "goharbor/redis-photon": "redis",
	"goharbor/nginx-photon": "nginx", "goharbor/registry-photon": "registry",
	// Registries, storage, identity, observability
	"registry": "registry", "minio/minio": "minio",
	"prom/alertmanager": "alertmanager", "grafana/loki": "loki", "grafana/promtail": "promtail",
	"grafana/alloy": "alloy", "grafana/tempo": "tempo", "jaegertracing/all-in-one": "jaeger",
	// Change data capture
	"debezium/connect": "debezium", "debezium/server": "debezium", "quay.io/debezium/connect": "debezium",
	"quay.io/keycloak/keycloak": "keycloak", "keycloak/keycloak": "keycloak",
	"prom/prometheus": "prometheus", "grafana/grafana": "grafana",
}

// imagePrefixTypes match repositories by path prefix (whole projects shipping many images).
var imagePrefixTypes = []struct{ prefix, typ string }{
	{"goharbor/", "harbor"},
	{"bitnami/postgresql", "postgres"},
	{"bitnami/mysql", "mysql"},
	{"bitnami/mariadb", "mariadb"},
	{"bitnami/redis", "redis"},
	{"bitnami/mongodb", "mongodb"},
	{"bitnami/kafka", "kafka"},
	{"bitnami/rabbitmq", "rabbitmq"},
	{"bitnami/nginx", "nginx"},
}

// heuristicTokens are matched as whole dash/underscore/dot separated words of the
// repository name, e.g. "acme/postgres-backup-agent" is not postgres, but
// "acme/custom-postgres" is (heuristically).
var heuristicTokens = map[string]string{
	"postgres": "postgres", "postgresql": "postgres", "mysql": "mysql", "mariadb": "mariadb",
	"redis": "redis", "mongo": "mongodb", "mongodb": "mongodb", "kafka": "kafka",
	"rabbitmq": "rabbitmq", "nginx": "nginx", "elasticsearch": "elasticsearch",
	"debezium": "debezium",
}

// heuristicStopwords disqualify the heuristic: such images talk *to* a technology
// rather than *being* it (exporters, backup tools, admin UIs).
var heuristicStopwords = map[string]bool{
	"exporter": true, "backup": true, "admin": true, "ui": true, "insight": true, "commander": true,
	"operator": true, "client": true, "cli": true, "proxy": true, "agent": true, "migrate": true,
	"migrations": true, "connect": true, "init": true,
}

// Classify determines a service's technology from its labels and image.
// Precedence: stackdoctor.type label > image table > name heuristic.
// (User configuration in stackdoctor.yaml will slot in after labels in M2.3.)
func Classify(image string, labels map[string]string) (string, model.TypeSource) {
	if t := strings.ToLower(strings.TrimSpace(labels[LabelType])); typePattern.MatchString(t) {
		return t, model.TypeFromLabel
	}
	repo := Repository(image)
	if repo == "" {
		return TypeUnknown, model.TypeUnknown
	}
	if t, ok := imageTypes[repo]; ok {
		return t, model.TypeFromImage
	}
	for _, p := range imagePrefixTypes {
		if strings.HasPrefix(repo, p.prefix) {
			return p.typ, model.TypeFromImage
		}
	}
	last := repo[strings.LastIndex(repo, "/")+1:]
	if t, ok := imageTypes[last]; ok {
		return t, model.TypeFromImage
	}
	// Prometheus exporters follow a strong naming convention (node-exporter, redis_exporter…).
	if hasWord(last, "exporter") {
		return "exporter", model.TypeFromImage
	}
	if t := heuristic(last); t != "" {
		return t, model.TypeFromHeuristic
	}
	return TypeUnknown, model.TypeUnknown
}

func words(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
}

func hasWord(name, w string) bool {
	for _, x := range words(name) {
		if x == w {
			return true
		}
	}
	return false
}

func heuristic(name string) string {
	words := words(name)
	found := ""
	for _, w := range words {
		if heuristicStopwords[w] {
			return ""
		}
		if t, ok := heuristicTokens[w]; ok && found == "" {
			found = t
		}
	}
	return found
}

// Repository normalises an image reference to its repository path, without
// registry host, tag or digest, and without Docker Hub's "library/" prefix:
//
//	postgres:18                          → postgres
//	docker.io/library/redis:8-alpine     → redis
//	ghcr.io/acme/backend:1.5.0           → acme/backend
//	localhost:5000/team/app@sha256:…     → team/app
//	quay.io/keycloak/keycloak:26         → quay.io/keycloak/keycloak (kept: listed in table)
//	sha256:abcd…                         → "" (untagged image id)
func Repository(image string) string {
	ref := strings.ToLower(strings.TrimSpace(image))
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return ""
	}
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	// A tag is a ':' after the last '/'; earlier ':' belongs to a registry port.
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	parts := strings.Split(ref, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		if _, keep := imageTypes[ref]; keep {
			return ref
		}
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[0] == "library" {
		parts = parts[1:]
	}
	return strings.Join(parts, "/")
}
