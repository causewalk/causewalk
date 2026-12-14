// Command docsite generates the documentation site's content (M4.4): the
// pages under docs/ with Hugo front matter and links rewritten for the site,
// and a rule catalogue with one page per built-in rule and Go detector.
//
//	go run ./tools/docsite [-repo .] [-out site/content]
//	go run ./tools/docsite -check site/public [-base /causewalk/]
//
// It replaces out/docs and out/rules and touches nothing else; both are
// generated, so they are not checked in. `make site` runs it before Hugo,
// and with -check after Hugo to find broken links and anchors in the result.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/causewalk/causewalk/internal/cli"
)

func main() {
	repo := flag.String("repo", ".", "repository root")
	out := flag.String("out", "site/content", "Hugo content directory to write docs/ and rules/ into")
	check := flag.String("check", "", "instead of generating, check links in this built site directory")
	base := flag.String("base", "/causewalk/", "URL path the site is served under (with -check)")
	flag.Parse()
	if *check != "" {
		problems, err := checkSite(*check, *base)
		if err != nil {
			fmt.Fprintln(os.Stderr, "docsite:", err)
			os.Exit(1)
		}
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "broken link:", p)
		}
		if len(problems) > 0 {
			os.Exit(1)
		}
		return
	}
	if err := run(*repo, *out); err != nil {
		fmt.Fprintln(os.Stderr, "docsite:", err)
		os.Exit(1)
	}
}

func run(repo, out string) error {
	e, err := cli.BuiltinDiagnostics()
	if err != nil {
		return err
	}
	files := map[string][]byte{}
	if err := docPages(repo, files); err != nil {
		return err
	}
	if err := rulePages(repo, catalogue(e), files); err != nil {
		return err
	}
	for _, dir := range []string{"docs", "rules"} {
		if err := os.RemoveAll(filepath.Join(out, dir)); err != nil {
			return err
		}
	}
	for name, data := range files {
		p := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
