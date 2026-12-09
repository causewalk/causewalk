package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRulesList(t *testing.T) {
	t.Parallel()
	code, out, _ := runCLI(t, "rules", "list")
	if code != ExitOK || !strings.Contains(out, "redis.aof-corruption") || !strings.Contains(out, "critical") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, out, _ = runCLI(t, "rules", "list", "-o", "json")
	var list []ruleSummary
	if code != ExitOK || json.Unmarshal([]byte(out), &list) != nil || len(list) == 0 {
		t.Fatalf("exit %d, json:\n%s", code, out)
	}
	found := false
	for _, r := range list {
		if r.ID == "redis.aof-corruption" {
			found = r.Source == "builtin:redis/aof-corruption.yaml"
		}
	}
	if !found {
		t.Errorf("redis.aof-corruption missing or wrong source: %+v", list)
	}
}

func TestRulesShow(t *testing.T) {
	t.Parallel()
	code, out, _ := runCLI(t, "rules", "show", "redis.aof-corruption")
	if code != ExitOK || !strings.Contains(out, "id: redis.aof-corruption") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "rules", "show", "nope.nope"); code != ExitUsage {
		t.Errorf("unknown rule exit = %d", code)
	}
}

func TestRulesValidate(t *testing.T) {
	t.Parallel()
	if code, out, _ := runCLI(t, "rules", "validate"); code != ExitOK || !strings.Contains(out, "valid") {
		t.Fatalf("built-in rules: exit %d %s", code, out)
	}

	dir := t.TempDir()
	good := `id: custom.x
version: 1
name: X
severity: warning
confidence: low
match: { all: [ { logs: { contains_any: [x] } } ] }
recommendation: [Do y.]
`
	bad := strings.Replace(good, "custom.x", "custom.y", 1) + "severityy: high\n"
	dup := good
	write := func(name, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ok/x.yaml", good)
	if code, out, _ := runCLI(t, "rules", "validate", filepath.Join(dir, "ok")); code != ExitOK || !strings.Contains(out, "✓ 1 rule valid") {
		t.Fatalf("valid dir: exit %d %s", code, out)
	}

	write("mixed/x.yaml", good)
	write("mixed/sub/dup.yml", dup)
	write("mixed/bad.yaml", bad)
	code, _, errOut := runCLI(t, "rules", "validate", filepath.Join(dir, "mixed"))
	if code != ExitUsage {
		t.Fatalf("invalid dir: exit %d", code)
	}
	for _, want := range []string{"bad.yaml", "severityy", "duplicate rule id \"custom.x\""} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr missing %q:\n%s", want, errOut)
		}
	}

	if code, _, _ := runCLI(t, "rules", "validate", t.TempDir()); code != ExitUsage {
		t.Errorf("empty dir should be a usage error, got %d", code)
	}
}
