package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// repoURL is where links to files outside docs/ point (source, examples, ROADMAP…).
const repoURL = "https://github.com/causewalk/causewalk"

// section groups pages in the sidebar; "" is the top of /docs.
type section struct {
	dir, title string
	weight     int
}

var sections = []section{
	{"usage", "Using Causewalk", 10},
	{"providers", "Providers", 20},
	{"extending", "Extending", 30},
}

// page places one docs/*.md file on the site.
type page struct {
	file      string // name in docs/
	section   string // sections[].dir or ""
	weight    int
	linkTitle string // shorter sidebar title; empty: the page title
}

// pages lists every docs/*.md file that is published. A file in docs/ that is
// neither here nor in skipped is an error, so a new page is never left out
// silently.
var pages = []page{
	{file: "getting-started.md", weight: 1},
	{file: "config.md", section: "usage", weight: 1},
	{file: "services.md", section: "usage", weight: 2, linkTitle: "Declared services"},
	{file: "output.md", section: "usage", weight: 3},
	{file: "ci.md", section: "usage", weight: 4, linkTitle: "CI/CD"},
	{file: "mcp.md", section: "usage", weight: 5},
	{file: "kubernetes.md", section: "providers", weight: 1},
	{file: "postgres.md", section: "providers", weight: 2, linkTitle: "PostgreSQL"},
	{file: "redis.md", section: "providers", weight: 3, linkTitle: "Redis"},
	{file: "rule-authoring.md", section: "extending", weight: 1},
	{file: "rule-repos.md", section: "extending", weight: 2},
	{file: "plugins.md", section: "extending", weight: 3},
	{file: "provider-authoring.md", section: "extending", weight: 4},
}

// skipped are docs for maintainers; links to them go to GitHub.
var skipped = map[string]bool{"releasing.md": true}

// sitePath is the URL path of a published docs file, e.g. "/docs/usage/config/".
func sitePath(p page) string {
	slug := strings.TrimSuffix(p.file, ".md")
	if p.section == "" {
		return "/docs/" + slug + "/"
	}
	return "/docs/" + p.section + "/" + slug + "/"
}

func docPages(repo string, files map[string][]byte) error {
	entries, err := os.ReadDir(filepath.Join(repo, "docs"))
	if err != nil {
		return err
	}
	byFile := map[string]page{}
	for _, p := range pages {
		byFile[p.file] = p
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".md") || skipped[n] {
			continue
		}
		if _, ok := byFile[n]; !ok {
			return fmt.Errorf("docs/%s is not placed on the site: add it to pages or skipped in tools/docsite/docs.go", n)
		}
	}
	l := linker{repo: repo, byFile: byFile}
	titles := map[string]string{}
	for _, p := range pages {
		src, err := os.ReadFile(filepath.Join(repo, "docs", p.file)) //nolint:gosec // a fixed page list under the repository
		if err != nil {
			return fmt.Errorf("docs/%s is listed in pages: %w", p.file, err)
		}
		out, title, err := l.convert(p, string(src))
		if err != nil {
			return fmt.Errorf("docs/%s: %w", p.file, err)
		}
		titles[p.file] = title
		files[strings.TrimPrefix(sitePath(p), "/")+"index.md"] = out
	}
	files["docs/_index.md"] = docsIndex(titles)
	for _, s := range sections {
		files["docs/"+s.dir+"/_index.md"] = frontMatter(map[string]any{"title": s.title, "weight": s.weight}, "")
	}
	return nil
}

func docsIndex(titles map[string]string) []byte {
	var b strings.Builder
	b.WriteString("Causewalk finds the likely root cause of a failure across Docker hosts, Linux servers, PostgreSQL, Redis and Kubernetes, without installing anything on them and without changing anything.\n\n")
	b.WriteString("New here? Start with [Getting started](getting-started/). Every diagnostic Causewalk runs is listed in the [rule catalogue](../rules/).\n\n")
	for _, s := range sections {
		fmt.Fprintf(&b, "## %s\n\n", s.title)
		var ps []page
		for _, p := range pages {
			if p.section == s.dir {
				ps = append(ps, p)
			}
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].weight < ps[j].weight })
		for _, p := range ps {
			fmt.Fprintf(&b, "- [%s](%s)\n", titles[p.file], rel("/docs/", sitePath(p)))
		}
		b.WriteString("\n")
	}
	return frontMatter(map[string]any{"title": "Documentation", "linkTitle": "Docs", "weight": 1}, b.String())
}

type linker struct {
	repo   string
	byFile map[string]page
}

var (
	fence  = regexp.MustCompile("^\\s*(```|~~~)")
	mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
)

// convert turns a docs file into a Hugo page: the leading "# Title" becomes
// front matter and relative links point at the site or at GitHub.
func (l linker) convert(p page, src string) ([]byte, string, error) {
	lines := strings.Split(src, "\n")
	if !strings.HasPrefix(lines[0], "# ") {
		return nil, "", fmt.Errorf("first line must be the page title (# Title)")
	}
	title := strings.TrimSpace(strings.TrimPrefix(lines[0], "# "))
	body := lines[1:]
	from := sitePath(p)
	inFence := false
	for i, line := range body {
		if fence.MatchString(line) {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		var err error
		body[i] = mdLink.ReplaceAllStringFunc(line, func(m string) string {
			target := m[2 : len(m)-1]
			t, e := l.link(from, target)
			if e != nil && err == nil {
				err = e
			}
			return "](" + t + ")"
		})
		if err != nil {
			return nil, "", err
		}
	}
	fm := map[string]any{"title": title, "weight": p.weight}
	if p.linkTitle != "" {
		fm["linkTitle"] = p.linkTitle
	}
	return frontMatter(fm, strings.TrimLeft(strings.Join(body, "\n"), "\n")), title, nil
}

// link rewrites one link target of a docs file shown at site path from.
func (l linker) link(from, target string) (string, error) {
	if strings.HasPrefix(target, "#") || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
		return target, nil
	}
	file, anchor, _ := strings.Cut(target, "#")
	if anchor != "" {
		anchor = "#" + anchor
	}
	resolved := path.Clean(path.Join("docs", file))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || path.IsAbs(file) {
		return "", fmt.Errorf("link %q leaves the repository", target)
	}
	if resolved == "rules/builtin" { // the rule files: on the site, their catalogue
		return rel(from, "/rules/") + anchor, nil
	}
	if dir, name := path.Split(resolved); dir == "docs/" {
		if p, ok := l.byFile[name]; ok {
			return rel(from, sitePath(p)) + anchor, nil
		}
	}
	info, err := os.Stat(filepath.Join(l.repo, filepath.FromSlash(resolved)))
	if err != nil {
		return "", fmt.Errorf("link %q: %w", target, err)
	}
	kind := "blob"
	if info.IsDir() {
		kind = "tree"
	}
	return repoURL + "/" + kind + "/main/" + resolved + anchor, nil
}

// rel is the relative URL from page path from to page path to; both are
// directory-style paths ("/docs/usage/config/"), as Hugo serves pages.
func rel(from, to string) string {
	f := strings.Split(strings.Trim(from, "/"), "/")
	t := strings.Split(strings.Trim(to, "/"), "/")
	i := 0
	for i < len(f) && i < len(t) && f[i] == t[i] {
		i++
	}
	r := strings.Repeat("../", len(f)-i) + strings.Join(t[i:], "/")
	if r == "" {
		return "./"
	}
	if !strings.HasSuffix(r, "/") {
		r += "/"
	}
	return r
}

// frontMatter writes YAML front matter (as JSON values, which YAML accepts)
// in a stable key order, then the body.
func frontMatter(fields map[string]any, body string) []byte {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("---\n")
	for _, k := range keys {
		v, err := json.Marshal(fields[k])
		if err != nil {
			panic(err) // only strings, numbers and string slices are passed
		}
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	b.WriteString("---\n\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteString("\n")
	}
	return []byte(b.String())
}
