package cli

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/providers/docker/dockertest"
	"github.com/causewalk/causewalk/internal/report"
)

// corpusEntry is one line of testdata/redaction/corpus.txt.
type corpusEntry struct{ text, secret string }

func loadCorpus(t *testing.T) []corpusEntry {
	t.Helper()
	f, err := os.Open("../../testdata/redaction/corpus.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []corpusEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		text, secret, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("corpus line without tab: %q", line)
		}
		out = append(out, corpusEntry{strings.ReplaceAll(text, `\n`, "\n"), secret})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestNoSecretInAnyOutput puts every corpus secret where a target can leak it
// (log lines, labels, health probe output, start error, DOCKER_HOST) and checks
// that none survives in any command and output format (AGENTS.md §9).
func TestNoSecretInAnyOutput(t *testing.T) {
	t.Parallel()
	corpus := loadCorpus(t)
	d := dockertest.New(t)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

	labels := compose("leaky", "app", "1")
	var logs []dockertest.LogEntry
	for i, c := range corpus {
		labels["causewalk.note-"+string(rune('a'+i%26))+strings.Repeat("x", i/26)] = c.text
		for _, line := range strings.Split(c.text, "\n") {
			logs = append(logs, dockertest.LogEntry{At: now.Add(-2 * time.Minute), Stream: "stderr", Text: line})
		}
	}
	// A line that also triggers a finding, so the secret would reach evidence.
	logs = append(logs, dockertest.LogEntry{At: now.Add(-time.Minute), Stream: "stderr",
		Text: "Error: connect ECONNREFUSED postgres://app:Xy7pQ2vL@db:5432/reporting"})
	// Every corpus secret is also an environment value. Env reaches output
	// only in snapshots and diffs (container.config), always redacted.
	env := []string{"DATABASE_URL=postgres://app:EnvPw9x@leaky-db:5432/app", "CACHE_HOST=leaky-cache"}
	for i, c := range corpus {
		env = append(env, fmt.Sprintf("LEAK_%d=%s", i, c.text))
	}
	d.Add(dockertest.Fixture{ID: "l1", Name: "leaky-app-1", Image: "acme/app:1", Status: "running", Health: "unhealthy",
		Labels: labels, ProbeOutput: "mongosh --username admin --password Mg0Flag --eval ping", Env: env,
		Cmd:         []string{"node", "server.js", "--db-password=Mg0Flag"},
		Healthcheck: map[string]any{"Test": []string{"CMD-SHELL", "mongosh --username admin --password Mg0Flag --eval ping"}}})
	d.AddLogs("l1", false, logs...)
	d.Add(dockertest.Fixture{ID: "l2", Name: "leaky-web-1", Image: "nginx:1.27", Status: "exited", ExitCode: 128,
		Labels:     compose("leaky", "web", "1"),
		StateError: "driver failed programming external connectivity: redis://:R3disUrlPw@cache:6379 port is already allocated"})

	runs := []struct {
		args []string
		// shows target data (logs, evidence), so masks must appear
		showsData bool
	}{
		{[]string{"scan", "--color", "never"}, false},
		{[]string{"scan", "--color", "always"}, false},
		{[]string{"scan", "-o", "json"}, true},
		{[]string{"diagnose", "--color", "never", "--min-severity", "info"}, true},
		{[]string{"diagnose", "--color", "always", "--min-severity", "info"}, true},
		{[]string{"diagnose", "-o", "json"}, true},
		{[]string{"diagnose", "-o", "markdown", "--min-severity", "info"}, true},
		{[]string{"graph", "--evidence", "--color", "always"}, false},
		{[]string{"graph", "-o", "json"}, true},
		{[]string{"graph", "-o", "dot"}, false},
		{[]string{"graph", "-o", "mermaid"}, false},
	}
	// Snapshots and diffs carry configuration (env, command, health check).
	snapDir := filepath.Join(t.TempDir(), "snapshots")
	snapDeps := testDeps(d.Host())
	snapDeps.snapshotDir = func() (string, error) { return snapDir, nil }
	if code := runWith([]string{"snapshot", "create", "--name", "leak"}, &bytes.Buffer{}, &bytes.Buffer{}, snapDeps); code != ExitOK {
		t.Fatalf("snapshot create: exit %d", code)
	}
	runs = append(runs, []struct {
		args      []string
		showsData bool
	}{
		{[]string{"snapshot", "show", "leak", "-o", "json"}, true},
		{[]string{"snapshot", "show", "leak", "--color", "never"}, false},
		{[]string{"snapshot", "list"}, false},
		{[]string{"diff", "leak", "-o", "json"}, false},
		{[]string{"diff", "leak", "-o", "markdown"}, false},
		{[]string{"diff", "leak", "leak", "--color", "always"}, false},
	}...)
	fh, err := os.Open(filepath.Join(snapDir, "default", "leak.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(fh)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := io.ReadAll(zr)
	fh.Close()
	if !bytes.Contains(stored, []byte(`"container.config"`)) || !bytes.Contains(stored, []byte("****")) {
		t.Fatal("snapshot file has no configuration or no mask; did the data reach it?")
	}

	for _, run := range runs {
		args := run.args
		var out, errOut bytes.Buffer
		runWith(args, &out, &errOut, snapDeps)
		all := out.String() + errOut.String()
		if args[0] == "snapshot" && args[1] == "show" && args[len(args)-1] == "json" {
			all += string(stored) // the file itself, checked once
		}
		if run.showsData && !strings.Contains(all, "****") {
			t.Fatalf("%v: no mask in output; did the data reach it?\n%s", args, all)
		}
		for _, c := range corpus {
			if strings.Contains(all, c.secret) {
				t.Errorf("%v: secret %q leaked", args, c.secret)
			}
		}
		for _, s := range []string{"Xy7pQ2vL", "Mg0Flag", "R3disUrlPw", "EnvPw9x"} {
			if strings.Contains(all, s) {
				t.Errorf("%v: secret %q leaked", args, s)
			}
		}
	}

	// The TUI renders the same report through the per-service views.
	var fake fakeTUI
	deps := testDeps(d.Host())
	deps.interactive = func() bool { return true }
	deps.runTUI = fake.run
	runWith([]string{"tui"}, &bytes.Buffer{}, &bytes.Buffer{}, deps)
	var screens bytes.Buffer
	for _, style := range []report.Style{{}, {Color: true}} {
		for _, e := range report.Outline(fake.report, report.TextOptions{Now: now, Style: style}) {
			screens.WriteString(e.Text + "\n")
		}
		for _, svc := range fake.report.Services {
			opt := report.ServiceOptions{Now: now, Style: style, LogLines: 1000}
			_ = report.ServiceText(&screens, fake.report, svc.ID, opt)
			_ = report.LogsText(&screens, fake.report, svc.ID, opt)
		}
	}
	if !strings.Contains(screens.String(), "****") {
		t.Fatalf("tui: no mask in the service views; did the data reach them?\n%s", screens.String())
	}
	for _, c := range corpus {
		if strings.Contains(screens.String(), c.secret) {
			t.Errorf("tui: secret %q leaked", c.secret)
		}
	}
	for _, sec := range []string{"Xy7pQ2vL", "Mg0Flag", "R3disUrlPw"} {
		if strings.Contains(screens.String(), sec) {
			t.Errorf("tui: secret %q leaked", sec)
		}
	}

	// MCP responses carry the same data, including configuration (inspect_service).
	md, err := snapDeps.mcpDeps("")
	if err != nil {
		t.Fatal(err)
	}
	var mcpOut bytes.Buffer
	for _, c := range mcpCalls(t, md.mcpBackend(""), []mcpCall{
		{"scan_target", nil}, {"list_services", nil}, {"diagnose", map[string]any{"min_severity": "info"}},
		{"get_findings", nil}, {"get_dependency_graph", map[string]any{"include_weak": true}},
		{"inspect_service", map[string]any{"service": "leaky-app-1"}}, {"inspect_service", map[string]any{"service": "leaky-web-1"}},
		{"get_logs", map[string]any{"service": "leaky-app-1", "lines": 500}}, {"list_snapshots", nil},
		{"compare_snapshots", map[string]any{"from": "leak"}}, {"compare_snapshots", map[string]any{"from": "leak", "to": "leak"}},
	}) {
		mcpOut.WriteString(c + "\n")
	}
	if !strings.Contains(mcpOut.String(), "****") || !strings.Contains(mcpOut.String(), "LEAK_0") {
		t.Fatalf("mcp: no mask or no configuration in the responses; did the data reach them?\n%s", mcpOut.String())
	}
	for _, c := range corpus {
		if strings.Contains(mcpOut.String(), c.secret) {
			t.Errorf("mcp: secret %q leaked", c.secret)
		}
	}
	for _, sec := range []string{"Xy7pQ2vL", "Mg0Flag", "R3disUrlPw", "EnvPw9x"} {
		if strings.Contains(mcpOut.String(), sec) {
			t.Errorf("mcp: secret %q leaked", sec)
		}
	}

	// Credentials in DOCKER_HOST must not reach stdout or stderr either.
	for _, args := range [][]string{{"scan"}, {"diagnose", "-o", "json"}} {
		var out, errOut bytes.Buffer
		runWith(args, &out, &errOut, testDeps("tcp://admin:H0stPw@192.0.2.10:2376"))
		if all := out.String() + errOut.String(); strings.Contains(all, "H0stPw") {
			t.Errorf("%v: DOCKER_HOST password leaked:\n%s", args, all)
		}
	}
}
