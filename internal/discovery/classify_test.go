package discovery

import (
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestRepository(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"postgres:18":                            "postgres",
		"docker.io/library/redis:8-alpine":       "redis",
		"library/nginx":                          "nginx",
		"ghcr.io/acme/backend:1.5.0":             "acme/backend",
		"localhost:5000/team/app@sha256:deadbee": "team/app",
		"registry.local:5000/postgres":           "postgres",
		"quay.io/keycloak/keycloak:26.0":         "quay.io/keycloak/keycloak",
		"Apache/Kafka:3.9.0":                     "apache/kafka",
		"sha256:4f2a":                            "",
		"":                                       "",
	}
	for in, want := range tests {
		if got := Repository(in); got != want {
			t.Errorf("Repository(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	tests := []struct {
		image  string
		labels map[string]string
		typ    string
		source model.TypeSource
	}{
		// ROADMAP M1.2 acceptance table
		{"postgres:18", nil, "postgres", model.TypeFromImage},
		{"redis:8-alpine", nil, "redis", model.TypeFromImage},
		{"nginx:latest", nil, "nginx", model.TypeFromImage},
		{"apache/kafka:3.9.0", nil, "kafka", model.TypeFromImage},
		{"rabbitmq:management", nil, "rabbitmq", model.TypeFromImage},
		{"mongo:8", nil, "mongodb", model.TypeFromImage},
		{"goharbor/registry-photon:v2.12.0", nil, "harbor", model.TypeFromImage},
		{"mysql:8.4", nil, "mysql", model.TypeFromImage},
		// Variants
		{"bitnami/postgresql:16", nil, "postgres", model.TypeFromImage},
		{"confluentinc/cp-kafka:7.7.0", nil, "kafka", model.TypeFromImage},
		{"registry.example.com/mirror/postgres:17", nil, "postgres", model.TypeFromImage},
		{"quay.io/keycloak/keycloak:26", nil, "keycloak", model.TypeFromImage},
		// Label wins, and is normalised
		{"my-company/backend:latest", map[string]string{"stackdoctor.type": " Spring-Boot "}, "spring-boot", model.TypeFromLabel},
		{"postgres:18", map[string]string{"stackdoctor.type": "timescale"}, "timescale", model.TypeFromLabel},
		// Invalid label value is ignored
		{"redis:8", map[string]string{"stackdoctor.type": "rm -rf /"}, "redis", model.TypeFromImage},
		// Heuristic
		{"acme/custom-postgres:1", nil, "postgres", model.TypeFromHeuristic},
		{"acme/redis_cache:1", nil, "redis", model.TypeFromHeuristic},
		// Heuristic must not misfire on tools around a technology
		{"prometheuscommunity/postgres-exporter", nil, "unknown", model.TypeUnknown},
		{"acme/postgres-backup:1", nil, "unknown", model.TypeUnknown},
		{"redis/redisinsight:latest", nil, "unknown", model.TypeUnknown},
		{"rediscommander/redis-commander", nil, "unknown", model.TypeUnknown},
		// Nothing to go on
		{"my-company/backend:1.5.0", nil, "unknown", model.TypeUnknown},
		{"sha256:abcd", nil, "unknown", model.TypeUnknown},
	}
	for _, tt := range tests {
		typ, src := Classify(tt.image, tt.labels)
		if typ != tt.typ || src != tt.source {
			t.Errorf("Classify(%q, %v) = %s/%s, want %s/%s", tt.image, tt.labels, typ, src, tt.typ, tt.source)
		}
	}
}
