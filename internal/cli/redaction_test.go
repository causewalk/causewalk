package cli

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/providers/docker/dockertest"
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
		labels["stackdoctor.note-"+string(rune('a'+i%26))+strings.Repeat("x", i/26)] = c.text
		for _, line := range strings.Split(c.text, "\n") {
			logs = append(logs, dockertest.LogEntry{At: now.Add(-2 * time.Minute), Stream: "stderr", Text: line})
		}
	}
	// A line that also triggers a finding, so the secret would reach evidence.
	logs = append(logs, dockertest.LogEntry{At: now.Add(-time.Minute), Stream: "stderr",
		Text: "Error: connect ECONNREFUSED postgres://app:Xy7pQ2vL@db:5432/reporting"})
	d.Add(dockertest.Fixture{ID: "l1", Name: "leaky-app-1", Image: "acme/app:1", Status: "running", Health: "unhealthy",
		Labels: labels, ProbeOutput: "mongosh --username admin --password Mg0Flag --eval ping"})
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
	}
	for _, run := range runs {
		args := run.args
		var out, errOut bytes.Buffer
		runWith(args, &out, &errOut, testDeps(d.Host()))
		all := out.String() + errOut.String()
		if run.showsData && !strings.Contains(all, "****") {
			t.Fatalf("%v: no mask in output; did the data reach it?\n%s", args, all)
		}
		for _, c := range corpus {
			if strings.Contains(all, c.secret) {
				t.Errorf("%v: secret %q leaked", args, c.secret)
			}
		}
		for _, s := range []string{"Xy7pQ2vL", "Mg0Flag", "R3disUrlPw"} {
			if strings.Contains(all, s) {
				t.Errorf("%v: secret %q leaked", args, s)
			}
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
