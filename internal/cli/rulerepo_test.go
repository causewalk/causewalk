package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
)

const communityRule = `id: kafka.under-replicated
version: 1
name: Kafka partitions under-replicated
description: A broker logs under-replicated partitions.
severity: error
confidence: medium
match:
  service_type: kafka
  all:
    - logs:
        contains_any: ["UnderReplicatedPartitions"]
        within: 30m
role: either
recommendation:
  - text: Check broker health before reassigning partitions.
    command: kafka-topics.sh --describe --under-replicated-partitions --bootstrap-server localhost:9092
verification:
  - The under-replicated count is 0.
`

// A community repository goes from add to diagnosis, stops loading when its
// rules change, and loads again after trust.
func TestRuleRepoLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	dk := dockertest.New(t)
	dk.Add(dockertest.Fixture{ID: "k1", Name: "shop-kafka-1", Image: "apache/kafka:3.9.0", Status: "running", Labels: compose("shop", "kafka", "1")})
	dk.AddLogs("k1", false, dockertest.LogEntry{At: now.Add(-2 * time.Minute), Stream: "stdout",
		Text: "[2026-12-09 09:58:00,000] WARN UnderReplicatedPartitions=3 for topic orders (kafka.server.ReplicaManager)"})

	base := t.TempDir()
	cfg := filepath.Join(base, "config.yaml")
	repo := filepath.Join(base, "acme-rules")
	rulePath := filepath.Join(repo, "rules", "kafka", "under-replicated.yaml")
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath, []byte(communityRule), 0o600); err != nil {
		t.Fatal(err)
	}

	d := testDeps(dk.Host())
	d.configPath = func() (string, error) { return cfg, nil }
	run := func(args ...string) (string, int) {
		var out, errOut bytes.Buffer
		code := runWith(args, &out, &errOut, d)
		return out.String() + errOut.String(), code
	}

	if out, code := run("rules", "add", repo); code != ExitUsage || !strings.Contains(out, "--yes") {
		t.Fatalf("add without a terminal: exit %d\n%s", code, out)
	}
	out, code := run("rules", "add", repo, "--yes")
	if code != ExitOK || !strings.Contains(out, "kafka.under-replicated") || !strings.Contains(out, "$ kafka-topics.sh") ||
		!strings.Contains(out, "Added acme-rules with 1 rule") {
		t.Fatalf("add: exit %d\n%s", code, out)
	}
	if out, _ := run("rules", "list"); !strings.Contains(out, "Kafka partitions under-replicated (community:acme-rules)") {
		t.Fatalf("list:\n%s", out)
	}
	out, code = run("diagnose", "--color", "never", "--fail-on", "error")
	if code != ExitFindings || !strings.Contains(out, "rule from community:acme-rules") || !strings.Contains(out, "UnderReplicatedPartitions=3") {
		t.Fatalf("diagnose with the community rule: exit %d\n%s", code, out)
	}
	if out, _ := run("diagnose", "-o", "json"); !strings.Contains(out, `"origin": "community:acme-rules"`) {
		t.Fatalf("json has no origin:\n%s", out)
	}

	// git pull changed the rule: it no longer runs, and the report says why.
	if err := os.WriteFile(rulePath, []byte(strings.Replace(communityRule, "severity: error", "severity: critical", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = run("diagnose", "--color", "never", "--fail-on", "error")
	if code != ExitOK || strings.Contains(out, "community:acme-rules)") ||
		!strings.Contains(out, "rule repository acme-rules not loaded: its rules changed since they were trusted") {
		t.Fatalf("diagnose after change: exit %d\n%s", code, out)
	}
	out, code = run("rules", "trust", "acme-rules", "--yes")
	if code != ExitOK || !strings.Contains(out, "changed: kafka.under-replicated") || !strings.Contains(out, "Trusted acme-rules again") {
		t.Fatalf("trust: exit %d\n%s", code, out)
	}
	if out, code := run("diagnose", "--color", "never", "--fail-on", "critical"); code != ExitFindings || !strings.Contains(out, "CRITICAL · Kafka partitions under-replicated") {
		t.Fatalf("diagnose after trust: exit %d\n%s", code, out)
	}

	// A second repository may not reuse IDs, nor shadow a built-in rule.
	clash := filepath.Join(base, "clash")
	for name, content := range map[string]string{
		"rules/a.yaml": communityRule,
		"rules/b.yaml": strings.Replace(communityRule, "kafka.under-replicated", "redis.aof-corruption", 1),
	} {
		p := filepath.Join(clash, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, code = run("rules", "add", clash, "--yes")
	if code != ExitUsage || !strings.Contains(out, "kafka.under-replicated (already defined by community:acme-rules)") ||
		!strings.Contains(out, "redis.aof-corruption (already defined by built-in)") {
		t.Fatalf("clash: exit %d\n%s", code, out)
	}

	if out, code := run("rules", "remove", "acme-rules"); code != ExitOK || !strings.Contains(out, "removed") {
		t.Fatalf("remove: exit %d\n%s", code, out)
	}
	if out, code := run("diagnose", "--color", "never"); code != ExitOK || strings.Contains(out, "acme-rules") {
		t.Fatalf("diagnose after remove: exit %d\n%s", code, out)
	}
}
