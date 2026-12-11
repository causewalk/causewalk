package rulerepo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/rulerepo"
)

const ruleA = `id: kafka.under-replicated
version: 1
name: Kafka partitions under-replicated
description: A broker logs under-replicated partitions.
severity: warning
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

const ruleB = `id: kafka.broker-fenced
version: 1
name: Kafka broker fenced
description: The controller fenced a broker.
severity: error
confidence: high
match:
  service_type: kafka
  all:
    - logs:
        contains_any: ["is fenced"]
        within: 30m
role: cause
recommendation:
  - Check the broker's connectivity to the controller quorum.
verification:
  - The broker is unfenced.
`

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func repo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "rules/kafka/under-replicated.yaml", ruleA)
	write(t, root, "rules/kafka/fenced.yml", ruleB)
	write(t, root, "README.md", "not a rule")
	write(t, root, "testdata/scenarios/x/scenario.yaml", "not: a rule") // outside rules/
	write(t, root, "rules/.hidden/broken.yaml", "garbage: [")           // hidden dirs are skipped
	write(t, root, ".git/HEAD", "ref: refs/heads/main\n")
	write(t, root, ".git/packed-refs", "# pack-refs with: peeled\n0123456789abcdef0123456789abcdef01234567 refs/heads/main\n")
	return root
}

func TestRead(t *testing.T) {
	t.Parallel()
	root := repo(t)
	r, err := rulerepo.Read("acme", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rules) != 2 || r.Rules[0].ID != "kafka.broker-fenced" || r.Rules[0].Origin != "community:acme" {
		t.Fatalf("rules %+v", r.Rules)
	}
	if !strings.HasPrefix(r.Rules[0].Source, "community:acme/rules/kafka/") {
		t.Errorf("source %q", r.Rules[0].Source)
	}
	if r.Commit != "0123456789abcdef0123456789abcdef01234567" {
		t.Errorf("commit %q", r.Commit)
	}
	if cmds := r.Commands(); len(cmds) != 1 || !strings.HasPrefix(cmds[0], "kafka-topics.sh") {
		t.Errorf("commands %v", cmds)
	}

	again, err := rulerepo.Read("acme", root)
	if err != nil || again.Digest != r.Digest {
		t.Fatalf("digest not stable: %v", err)
	}
	rec := r.Record(time.Now())
	if !r.Compare(rec).Empty() {
		t.Error("unchanged repository compares as changed")
	}

	// A changed rule, a new one and a removed one.
	write(t, root, "rules/kafka/under-replicated.yaml", strings.Replace(ruleA, "severity: warning", "severity: error", 1))
	write(t, root, "rules/kafka/new.yaml", strings.Replace(ruleB, "kafka.broker-fenced", "kafka.isr-shrink", 1))
	if err := os.Remove(filepath.Join(root, "rules/kafka/fenced.yml")); err != nil {
		t.Fatal(err)
	}
	changed, err := rulerepo.Read("acme", root)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Digest == r.Digest {
		t.Fatal("digest did not change")
	}
	ch := changed.Compare(rec)
	if strings.Join(ch.Added, ",") != "kafka.isr-shrink" || strings.Join(ch.Changed, ",") != "kafka.under-replicated" ||
		strings.Join(ch.Removed, ",") != "kafka.broker-fenced" {
		t.Errorf("changes %+v", ch)
	}
}

func TestReadRefuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, root string)
		want  string
	}{
		{"no rules dir", func(t *testing.T, root string) { write(t, root, "x.yaml", ruleA) }, "no rules/ directory"},
		{"empty", func(t *testing.T, root string) { write(t, root, "rules/README.md", "") }, "contains no rules"},
		{"invalid rule", func(t *testing.T, root string) { write(t, root, "rules/a.yaml", "id: x\nunknown: 1\n") }, "a.yaml"},
		{"duplicate id", func(t *testing.T, root string) {
			write(t, root, "rules/a.yaml", ruleA)
			write(t, root, "rules/b.yaml", ruleA)
		}, "defined twice"},
		{"symlink", func(t *testing.T, root string) {
			write(t, root, "rules/a.yaml", ruleA)
			outside := filepath.Join(t.TempDir(), "b.yaml")
			if err := os.WriteFile(outside, []byte(ruleB), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(root, "rules", "b.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "symbolic links"},
		{"too large", func(t *testing.T, root string) {
			write(t, root, "rules/a.yaml", ruleA+"# "+strings.Repeat("x", 300<<10)+"\n")
		}, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			tt.setup(t, root)
			_, err := rulerepo.Read("acme", root)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
		})
	}
	if _, err := rulerepo.Read("Bad Name", repo(t)); err == nil {
		t.Error("invalid name accepted")
	}
	if _, err := rulerepo.Read("builtin", repo(t)); err == nil {
		t.Error(`"builtin" accepted`)
	}
}

func TestClashes(t *testing.T) {
	t.Parallel()
	r, err := rulerepo.Read("acme", repo(t))
	if err != nil {
		t.Fatal(err)
	}
	got := r.Clashes(map[string]string{"kafka.broker-fenced": "community:other", "redis.aof-corruption": "built-in"})
	if len(got) != 1 || got[0] != "kafka.broker-fenced (already defined by community:other)" {
		t.Errorf("clashes %v", got)
	}
}
