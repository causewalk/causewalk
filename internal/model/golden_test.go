package model

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const goldenReport = "testdata/report.golden.json"

// exampleReport is the Redis AOF corruption story from the PRD, expressed in the model.
// It doubles as living documentation of the JSON output schema.
func exampleReport(t *testing.T) Report {
	t.Helper()
	base := time.Date(2026, 12, 9, 9, 30, 0, 0, time.UTC)
	redis := MustServiceID("prod-app", KindContainer, "kfks-redis-1")
	backend := MustServiceID("prod-app", KindContainer, "kfks-backend-1")

	obs, err := NewObservation("prod-app", "docker", ObsContainerState, redis, base, ContainerState{
		ContainerID: "3f1c2a9d4b7e", Status: "restarting", Restarting: true, ExitCode: 1,
		RestartCount: 14, RestartPolicy: "always",
	})
	if err != nil {
		t.Fatal(err)
	}

	redisFinding := FindingID("redis.aof-corruption", []ServiceID{redis})
	const linkReason = "kfks-backend-1 depends on kfks-redis-1 (compose_depends_on, high confidence: backend depends_on redis), " +
		"and kfks-redis-1 showed problems 4s earlier; Redis AOF corruption likely explains it"
	backendFinding := FindingID("app.connection-refused", []ServiceID{backend})

	r := NewReport("0.1.0", base.Add(5*time.Second))
	r.Workspace = "kfks"
	r.Targets = []string{"prod-app"}
	r.Services = []Service{
		{
			ID: redis, Target: "prod-app", Name: "redis", Kind: KindContainer,
			Type: "redis", TypeSource: TypeFromImage, Project: "kfks", ComposeService: "redis", Image: "redis:8-alpine",
			Labels: map[string]string{"com.docker.compose.project": "kfks", "com.docker.compose.service": "redis"},
		},
		{
			ID: backend, Target: "prod-app", Name: "backend", Kind: KindContainer,
			Type: "spring-boot", TypeSource: TypeFromLabel, Project: "kfks", ComposeService: "backend", Image: "my-company/backend:1.5.0",
			Labels: map[string]string{"stackdoctor.type": "spring-boot"},
			Meta:   map[string]any{"env": map[string]any{"REDIS_HOST": "redis", "REDIS_PASSWORD": "****"}},
		},
	}
	r.Edges = []Edge{{
		From: backend, To: redis, Source: EdgeFromComposeDependsOn,
		Confidence: EdgeFromComposeDependsOn.DefaultConfidence(), Evidence: "backend depends_on redis",
	}}
	r.Observations = []Observation{obs}
	r.Findings = []Finding{
		{
			ID: redisFinding, RuleID: "redis.aof-corruption", Title: "Redis AOF corruption",
			Severity: SeverityCritical, Confidence: ConfidenceHigh, Role: RoleCause,
			Services: []ServiceID{redis},
			Evidence: []Evidence{
				{Service: redis, Source: "state", At: base, Text: "container state: restarting (restarts: 14)"},
				{Service: redis, Source: "logs", At: base.Add(-2 * time.Second), Text: "Bad file format reading the append only file appendonly.aof.1.incr.aof"},
			},
			Recommendation: []Step{
				{Text: "Back up the Redis data volume before any repair."},
				{Text: "Validate the AOF on a copy.", Command: "redis-check-aof appendonlydir/appendonly.aof.manifest"},
			},
			Verification: []Step{{Text: "Redis is running and healthy for at least 2 minutes."}},
			RootCause:    true,
			Impacts:      []string{backendFinding},
		},
		{
			ID: backendFinding, RuleID: "app.connection-refused", Title: "Connection refused to redis",
			Severity: SeverityError, Confidence: ConfidenceHigh, Role: RoleSymptom,
			Services: []ServiceID{backend},
			Evidence: []Evidence{
				{Service: backend, Source: "logs", At: base.Add(2 * time.Second), Text: "Unable to connect to Redis; nested exception is io.lettuce.core.RedisConnectionException"},
			},
			CausedBy:    []string{redisFinding},
			LinkReasons: []string{linkReason},
			Links: []Link{{
				Cause: redisFinding, Kind: LinkDependency, Confidence: ConfidenceHigh, Edge: &r.Edges[0],
				LagSeconds: new(4), Reason: linkReason,
			}},
		},
	}
	r.Gaps = []CapabilityGap{{
		Target: "prod-app", Provider: "linux", Check: "journal.errors",
		Reason: "user deploy cannot read the systemd journal (add to systemd-journal group)",
	}}
	return r
}

// TestReportGolden is deliberately not parallel: with UPDATE_GOLDEN it must finish
// writing the file before TestReportRoundTrip (parallel) reads it.
func TestReportGolden(t *testing.T) {
	got, err := json.MarshalIndent(exampleReport(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')

	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(goldenReport), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenReport, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenReport)
	if err != nil {
		t.Fatalf("read golden (run make golden to create it): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("report JSON differs from %s; if the change is intended run `make golden` and review the diff.\n--- got ---\n%s", goldenReport, got)
	}
}

func TestReportRoundTrip(t *testing.T) {
	t.Parallel()
	want, err := os.ReadFile(goldenReport)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(want))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("golden report does not decode strictly: %v", err)
	}
	if r.SchemaVersion != SchemaVersion {
		t.Errorf("schema_version = %d, want %d", r.SchemaVersion, SchemaVersion)
	}
	got, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(got, '\n'), want) {
		t.Error("decode → encode is not lossless")
	}
}
