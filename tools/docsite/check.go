package main

import (
	"fmt"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// attr matches href, src and id attributes, quoted or not (Hugo's minifier
// drops quotes where it can).
var attr = regexp.MustCompile(`\s(href|src|id)=("[^"]*"|'[^']*'|[^\s>]+)`)

// checkSite verifies every site-internal link and image in the built site:
// the target file exists and, for a link with a fragment, the target page has
// an element with that id. base is the site's path prefix ("/causewalk/").
func checkSite(dir, base string) ([]string, error) {
	pages := map[string]*htmlPage{} // URL path ("/causewalk/docs/") → page
	files := map[string]bool{}      // URL path of every file
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		r, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		u := base + filepath.ToSlash(r)
		files[u] = true
		if !strings.HasSuffix(u, ".html") {
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // a file found by walking the site directory given on the command line
		if err != nil {
			return err
		}
		pg := &htmlPage{ids: map[string]bool{}}
		for _, m := range attr.FindAllStringSubmatch(string(data), -1) {
			v := html.UnescapeString(strings.Trim(m[2], `"'`))
			if m[1] == "id" {
				pg.ids[v] = true
			} else {
				pg.links = append(pg.links, v)
			}
		}
		pages[u] = pg
		if strings.HasSuffix(u, "/index.html") {
			pages[strings.TrimSuffix(u, "index.html")] = pg
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var problems []string
	seen := map[string]bool{}
	for from, pg := range pages {
		if strings.HasSuffix(from, "/") {
			continue // the same page as its index.html
		}
		for _, l := range pg.links {
			target, ok := resolve(from, l)
			if !ok {
				continue
			}
			p, frag, _ := strings.Cut(target, "#")
			var problem string
			switch {
			case !strings.HasPrefix(p, base):
				problem = "outside the site"
			case !exists(files, p):
				problem = "not found"
			case frag != "" && pageAt(pages, p) != nil && !pageAt(pages, p).ids[frag]:
				problem = "no element with id " + frag
			}
			if problem != "" {
				msg := fmt.Sprintf("%s: %s: %s", from, l, problem)
				if !seen[msg] {
					seen[msg] = true
					problems = append(problems, msg)
				}
			}
		}
	}
	sort.Strings(problems)
	return problems, nil
}

type htmlPage struct {
	links []string
	ids   map[string]bool
}

// exists reports whether a URL path is served: a file, or a directory with an
// index.html ("/docs" is redirected to "/docs/").
func exists(files map[string]bool, p string) bool {
	return files[p] || files[strings.TrimSuffix(p, "/")+"/index.html"]
}

func pageAt(pages map[string]*htmlPage, p string) *htmlPage {
	if pg := pages[p]; pg != nil {
		return pg
	}
	return pages[strings.TrimSuffix(p, "/")+"/"]
}

// resolve returns the absolute path (and fragment) of a site-internal link on
// page from, or false for external links, data URIs and other schemes.
func resolve(from, link string) (string, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "" || u.Host != "" || link == "" {
		return "", false
	}
	p := u.Path
	switch {
	case p == "":
		p = from
	case !strings.HasPrefix(p, "/"):
		p = path.Join(path.Dir(from), p)
		if strings.HasSuffix(u.Path, "/") && !strings.HasSuffix(p, "/") {
			p += "/"
		}
	}
	if u.Fragment != "" {
		return p + "#" + u.Fragment, true
	}
	return p, true
}
