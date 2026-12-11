package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

func TestMdText(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"plain text", "plain text"},
		{"a|b", `a\|b`},
		{"<img src=x onerror=alert(1)>", `\<img src=x onerror=alert(1)\>`},
		{"![x](http://evil)", `\!\[x\](http://evil)`},
		{"**bold** _it_ `code` ~~s~~", `\*\*bold\*\* \_it\_ \` + "`" + `code\` + "`" + ` \~\~s\~\~`},
		{"line1\nline2", "line1 line2"},
		{"&amp; #1", `\&amp; \#1`},
		{"compose_depends_on _x_ a_", `compose_depends_on \_x\_ a\_`},
	}
	for _, tt := range tests {
		if got := mdText(tt.in); got != tt.want {
			t.Errorf("mdText(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestMdCode(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"", ""},
		{"redis:7", "`redis:7`"},
		{"a`b", "``a`b``"},
		{"`x", "`` `x ``"},
		{"a|b", "`a\\|b`"},
	}
	for _, tt := range tests {
		if got := mdCode(tt.in); got != tt.want {
			t.Errorf("mdCode(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// Log lines from a target go into fenced blocks whose fence they cannot close,
// and titles or names cannot open HTML or links in the rendered page.
func TestDiagnoseMarkdownContainsTargetText(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 9, 9, 54, 0, 0, time.UTC)
	id := model.ServiceID("local/container/web")
	r := model.NewReport("v1", at.Add(6*time.Minute))
	r.Targets = []string{"local"}
	r.Services = []model.Service{{ID: id, Name: "web", Target: "local", Kind: model.KindContainer}}
	r.Findings = []model.Finding{{
		ID: "f1", Title: "Bad <script>alert(1)</script>", Severity: model.SeverityError, Confidence: model.ConfidenceMedium,
		Services: []model.ServiceID{id},
		Evidence: []model.Evidence{
			{Source: "logs", At: at, Text: "```\n</details><img src=x>"},
		},
		Recommendation: []model.Step{{Text: "Check [the docs](http://evil)", Command: "docker logs web"}},
	}}
	r.Gaps = []model.CapabilityGap{
		{Target: "local", Provider: "docker", Check: "logs", Reason: "permission <denied>"},
		{Target: "local", Provider: "docker", Check: "logs", Reason: "permission <denied>"},
	}
	var b bytes.Buffer
	if err := DiagnoseMarkdown(&b, r, DiagnoseOptions{MinSeverity: model.SeverityWarning, RulesChecked: 3}); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{
		"#### ERROR · Bad \\<script\\>alert(1)\\</script\\>",
		"````text\n[logs 2026-12-09 09:54:00 UTC] ``` </details><img src=x>\n````",
		"1. Check \\[the docs\\](http://evil)\n\n   ```sh\n   docker logs web\n   ```",
		"- `local/docker` logs: permission \\<denied\\> (×2)",
		"**0 root-cause candidates, 0 related findings, 1 unexplained finding.**",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("markdown lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ago") {
		t.Errorf("markdown must use absolute times:\n%s", got)
	}
}
