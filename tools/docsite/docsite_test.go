package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/internal/cli"
)

func TestRel(t *testing.T) {
	t.Parallel()
	tests := []struct{ from, to, want string }{
		{"/docs/usage/config/", "/docs/usage/output/", "../output/"},
		{"/docs/usage/config/", "/docs/providers/redis/", "../../providers/redis/"},
		{"/docs/", "/docs/getting-started/", "getting-started/"},
		{"/docs/extending/rule-authoring/", "/rules/", "../../../rules/"},
		{"/docs/", "/docs/", "./"},
	}
	for _, tt := range tests {
		if got := rel(tt.from, tt.to); got != tt.want {
			t.Errorf("rel(%q, %q) = %q, want %q", tt.from, tt.to, got, tt.want)
		}
	}
}

func TestLink(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	for _, d := range []string{"docs", "pkg/sdk", "rules/builtin"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"ROADMAP.md", "docs/releasing.md", "pkg/sdk/finding.go"} {
		if err := os.WriteFile(filepath.Join(repo, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l := linker{repo: repo, byFile: map[string]page{
		"config.md":   {file: "config.md", section: "usage"},
		"postgres.md": {file: "postgres.md", section: "providers"},
	}}
	from := "/docs/usage/output/"
	tests := []struct{ target, want string }{
		{"config.md", "../config/"},
		{"config.md#snapshots", "../config/#snapshots"},
		{"postgres.md#how-it-connects", "../../providers/postgres/#how-it-connects"},
		{"#exit-codes", "#exit-codes"},
		{"https://redis.io/docs/", "https://redis.io/docs/"},
		{"../ROADMAP.md", repoURL + "/blob/main/ROADMAP.md"},
		{"releasing.md", repoURL + "/blob/main/docs/releasing.md"},
		{"../pkg/sdk", repoURL + "/tree/main/pkg/sdk"},
		{"../pkg/sdk/finding.go", repoURL + "/blob/main/pkg/sdk/finding.go"},
		{"../rules/builtin/", "../../../rules/"},
	}
	for _, tt := range tests {
		got, err := l.link(from, tt.target)
		if err != nil || got != tt.want {
			t.Errorf("link(%q) = %q, %v; want %q", tt.target, got, err, tt.want)
		}
	}
	for _, bad := range []string{"missing.md", "../../outside.md", "/etc/passwd"} {
		if got, err := l.link(from, bad); err == nil {
			t.Errorf("link(%q) = %q, want an error", bad, got)
		}
	}
}

func TestConvert(t *testing.T) {
	t.Parallel()
	l := linker{byFile: map[string]page{"config.md": {file: "config.md", section: "usage"}}}
	src := "# Output and exit codes\n\nSee [config](config.md).\n\n```yaml\nlink: [not a link](config.md)\n```\n"
	out, title, err := l.convert(page{file: "output.md", section: "usage", weight: 3, linkTitle: "Output"}, src)
	if err != nil {
		t.Fatal(err)
	}
	if title != "Output and exit codes" {
		t.Errorf("title = %q", title)
	}
	want := "---\nlinkTitle: \"Output\"\ntitle: \"Output and exit codes\"\nweight: 3\n---\n\n" +
		"See [config](../config/).\n\n```yaml\nlink: [not a link](config.md)\n```\n"
	if string(out) != want {
		t.Errorf("convert =\n%s\nwant\n%s", out, want)
	}
	if _, _, err := l.convert(page{file: "x.md"}, "no title\n"); err == nil {
		t.Error("a page without a leading # title must be an error")
	}
}

// TestGenerate runs the generator on this repository: every docs page is
// placed, every rule and detector gets a page, and rule text cannot inject HTML.
func TestGenerate(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	if err := run("../..", out); err != nil {
		t.Fatal(err)
	}
	e, err := cli.BuiltinDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	list := catalogue(e)
	if len(list) != len(e.Rules())+len(e.Detectors()) {
		t.Fatalf("catalogue has %d entries", len(list))
	}
	for _, en := range list {
		p := filepath.Join(out, "rules", en.group(), en.slug()+".md")
		data, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v", en.ID, err)
			continue
		}
		if !strings.Contains(string(data), "`"+en.ID+"`") {
			t.Errorf("%s: page does not name the rule ID", en.ID)
		}
	}
	idx, err := os.ReadFile(filepath.Join(out, "rules", "_index.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(idx), "\n| [") != len(list) {
		t.Errorf("rule index lists %d rules, want %d", strings.Count(string(idx), "\n| ["), len(list))
	}
	for _, p := range pages {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(strings.TrimPrefix(sitePath(p), "/")), "index.md")); err != nil {
			t.Errorf("docs/%s: %v", p.file, err)
		}
	}
	// A steps placeholder such as <container> must stay visible text.
	if got := text("docker logs <container> | tail"); got != `docker logs &lt;container&gt; \| tail` {
		t.Errorf("text() = %q", got)
	}
}

func TestDocsMustBePlaced(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "new-page.md"), []byte("# New\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := docPages(repo, map[string][]byte{})
	if err == nil || !strings.Contains(err.Error(), "new-page.md") {
		t.Errorf("unplaced docs page: err = %v", err)
	}
}

func TestCheckSite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"index.html":           `<a href=docs/>Docs</a><a href="/causewalk/docs/a/#intro">A</a><img src=/causewalk/logo.svg><a href="https://example.com/x">ext</a>`,
		"logo.svg":             ``,
		"docs/index.html":      `<a href="a/#missing">bad anchor</a><a href="../nope/">missing</a><a href="/other/">outside</a><a href=#top>top</a><h1 id=top>`,
		"docs/a/index.html":    `<h2 id="intro">Intro</h2><a href="../">up</a><a href="/causewalk/docs">no slash</a>`,
		"docs/a/b/x/index.htm": ``,
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := checkSite(dir, "/causewalk/")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/causewalk/docs/index.html: ../nope/: not found",
		"/causewalk/docs/index.html: /other/: outside the site",
		"/causewalk/docs/index.html: a/#missing: no element with id missing",
	}
	if !slices.Equal(got, want) {
		t.Errorf("checkSite =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
