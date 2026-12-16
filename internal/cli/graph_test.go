package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/internal/model"
)

func TestGraphJSONAndFlags(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"graph", "-o", "json"}, &out, &errOut, testDeps(d.Host())); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Edges) != 6 || len(r.Findings) != 0 {
		t.Errorf("graph JSON: %d edges, %d findings (graph runs no rules)", len(r.Edges), len(r.Findings))
	}
	for _, o := range r.Observations {
		if o.Kind == model.ObsContainerLogs {
			t.Error("graph does not need logs")
		}
	}

	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"graph", "-o", "yaml"}, ExitUsage, "want text, tree, json, dot or mermaid"},
		{[]string{"graph", "--weak", "--color", "never"}, ExitOK, "kfks-nginx-1 (nginx)"},
	} {
		var out, errOut bytes.Buffer
		if code := runWith(tt.args, &out, &errOut, testDeps(d.Host())); code != tt.code {
			t.Fatalf("%v: exit %d, want %d: %s", tt.args, code, tt.code, errOut.String())
		}
		if !strings.Contains(out.String()+errOut.String(), tt.want) {
			t.Errorf("%v: missing %q:\n%s%s", tt.args, tt.want, out.String(), errOut.String())
		}
	}
}

func TestGraphUnreachable(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := runWith([]string{"graph"}, &out, &errOut, testDeps("unix:///nonexistent/docker.sock"))
	if code != ExitConnection {
		t.Fatalf("exit %d, want %d", code, ExitConnection)
	}
}
