package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Golden text outputs make layout changes visible as reviewed diffs.
// Regenerate with `make golden` (UPDATE_GOLDEN=1).
func TestGoldenText(t *testing.T) {
	tests := []struct {
		file  string
		stack func(*testing.T) string
		args  []string
	}{
		{"scan.txt", func(t *testing.T) string { return fakeStack(t).Host() }, []string{"scan", "--color", "never"}},
		{"diagnose.txt", func(t *testing.T) string { return aofStack(t).Host() }, []string{"diagnose", "--color", "never"}},
		{"diagnose.md", func(t *testing.T) string { return aofStack(t).Host() }, []string{"diagnose", "-o", "markdown"}},
		{"diagnose.color.txt", func(t *testing.T) string { return aofStack(t).Host() }, []string{"diagnose", "--color", "always"}},
		{"graph.txt", func(t *testing.T) string { return aofStack(t).Host() }, []string{"graph", "--color", "never", "--evidence"}},
		{"graph.tree.txt", func(t *testing.T) string { return aofStack(t).Host() }, []string{"graph", "-o", "tree", "--color", "never"}},
		{"graph.dot", func(t *testing.T) string { return aofStack(t).Host() }, []string{"graph", "-o", "dot"}},
		{"graph.mmd", func(t *testing.T) string { return aofStack(t).Host() }, []string{"graph", "-o", "mermaid"}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			host := tt.stack(t)
			var out, errOut bytes.Buffer
			runWith(tt.args, &out, &errOut, testDeps(host))
			got := strings.ReplaceAll(out.String(), host, "unix:///fake/docker.sock")
			path := filepath.Join("testdata", tt.file)
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run `make golden`)", err)
			}
			if got != string(want) {
				t.Errorf("%s differs from the golden file; run `make golden` and review the diff\n--- got ---\n%s", path, got)
			}
		})
	}
}
