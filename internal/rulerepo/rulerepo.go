// Package rulerepo reads community rule repositories (ARCHITECTURE §15):
// directories of YAML rules the user cloned, pinned by the digest of their
// rule files. It never touches the network.
package rulerepo

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/diagnostics"
)

// RulesDir is the directory of a repository that holds its rules.
const RulesDir = "rules"

// Limits on a repository.
const (
	maxFiles     = 500
	maxRuleBytes = 256 << 10
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)

// ValidName checks a repository name.
func ValidName(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("repository name %q: want 2-31 lower-case letters, digits or dashes, starting with a letter", name)
	}
	if name == "builtin" {
		return errors.New(`"builtin" is reserved`)
	}
	return nil
}

// Repo is a repository as it is on disk now.
type Repo struct {
	Name string
	// Dir is the absolute path of the repository.
	Dir string
	// Commit is the checked-out git commit, if Dir is a git clone.
	Commit string
	// Digest covers every rule file (path and content).
	Digest string
	// Files maps a rule ID to the digest of its file.
	Files map[string]string
	Rules []*diagnostics.Rule
}

// Origin is how findings of this repository's rules are labelled.
func Origin(name string) string { return "community:" + name }

// Read loads the rules of the repository at dir. Each file is read once and
// hashed and parsed from the same bytes, so what is digested is what loads.
// Symbolic links, oversized files and invalid rules are errors.
func Read(name, dir string) (Repo, error) {
	if err := ValidName(name); err != nil {
		return Repo{}, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Repo{}, err
	}
	root := filepath.Join(abs, RulesDir)
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return Repo{}, fmt.Errorf("%s has no %s/ directory (rules live in %s/**/*.yaml)", abs, RulesDir, RulesDir)
	}
	r := Repo{Name: name, Dir: abs, Commit: gitCommit(abs), Files: map[string]string{}}
	type file struct {
		rel string
		sum [32]byte
	}
	var (
		files []file
		errs  []error
	)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("%s: symbolic links are not followed", p))
			return nil
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			return nil
		}
		if len(files) >= maxFiles {
			return fmt.Errorf("more than %d rule files", maxFiles)
		}
		rel, err := filepath.Rel(abs, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxRuleBytes {
			errs = append(errs, fmt.Errorf("%s: file too large (%d bytes, max %d)", rel, info.Size(), maxRuleBytes))
			return nil
		}
		data, err := os.ReadFile(p) //nolint:gosec // a rule file in a repository the user registered
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		files = append(files, file{rel, sum})
		rule, err := diagnostics.ParseRule(Origin(name)+"/"+rel, data)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		rule.Origin = Origin(name)
		if _, dup := r.Files[rule.ID]; dup {
			errs = append(errs, fmt.Errorf("%s: rule id %q is defined twice in the repository", rel, rule.ID))
			return nil
		}
		r.Files[rule.ID] = hex.EncodeToString(sum[:])
		r.Rules = append(r.Rules, rule)
		return nil
	})
	if err != nil {
		return Repo{}, fmt.Errorf("read %s: %w", abs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return Repo{}, err
	}
	if len(r.Rules) == 0 {
		return Repo{}, fmt.Errorf("%s/%s contains no rules", abs, RulesDir)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s\x00%x\n", f.rel, f.sum)
	}
	r.Digest = hex.EncodeToString(h.Sum(nil))
	sort.Slice(r.Rules, func(i, j int) bool { return r.Rules[i].ID < r.Rules[j].ID })
	return r, nil
}

// Clashes lists the repository's rule IDs that are already taken.
func (r Repo) Clashes(taken map[string]string) []string {
	var out []string
	for _, rule := range r.Rules {
		if by, ok := taken[rule.ID]; ok {
			out = append(out, fmt.Sprintf("%s (already defined by %s)", rule.ID, by))
		}
	}
	return out
}

// Commands lists, once each, the commands the repository's steps show.
func (r Repo) Commands() []string {
	var out []string
	for _, rule := range r.Rules {
		for _, s := range slices.Concat(rule.Recommendation, rule.Verification) {
			if s.Command != "" && !slices.Contains(out, s.Command) {
				out = append(out, s.Command)
			}
		}
	}
	return out
}

// Record is what the user trusts.
func (r Repo) Record(now time.Time) config.TrustedRuleRepo {
	return config.TrustedRuleRepo{Path: r.Dir, Commit: r.Commit, Digest: r.Digest, Rules: r.Files, TrustedAt: now.UTC()}
}

// Changes compares the repository with its trusted record.
type Changes struct {
	Added, Removed, Changed []string
}

// Empty reports whether no rule changed.
func (c Changes) Empty() bool { return len(c.Added)+len(c.Removed)+len(c.Changed) == 0 }

// Compare lists the rules added, removed and changed since rec.
func (r Repo) Compare(rec config.TrustedRuleRepo) Changes {
	var c Changes
	for id, sum := range r.Files {
		switch old, ok := rec.Rules[id]; {
		case !ok:
			c.Added = append(c.Added, id)
		case old != sum:
			c.Changed = append(c.Changed, id)
		}
	}
	for id := range rec.Rules {
		if _, ok := r.Files[id]; !ok {
			c.Removed = append(c.Removed, id)
		}
	}
	slices.Sort(c.Added)
	slices.Sort(c.Removed)
	slices.Sort(c.Changed)
	return c
}

// gitCommit reads the checked-out commit from dir/.git without running git;
// empty when it cannot tell (not a clone, a worktree, an unusual layout).
func gitCommit(dir string) string {
	head, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD")) //nolint:gosec // inside the registered repository
	if err != nil {
		return ""
	}
	h := strings.TrimSpace(string(head))
	ref, ok := strings.CutPrefix(h, "ref: ")
	if !ok {
		return validSHA(h)
	}
	if !strings.HasPrefix(ref, "refs/") || strings.Contains(ref, "..") {
		return ""
	}
	if b, err := os.ReadFile(filepath.Join(dir, ".git", filepath.FromSlash(ref))); err == nil { //nolint:gosec // a ref inside .git
		return validSHA(strings.TrimSpace(string(b)))
	}
	packed, err := os.ReadFile(filepath.Join(dir, ".git", "packed-refs")) //nolint:gosec // inside .git
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(packed))
	for sc.Scan() {
		if sha, name, ok := strings.Cut(sc.Text(), " "); ok && name == ref {
			return validSHA(sha)
		}
	}
	return ""
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

func validSHA(s string) string {
	if shaPattern.MatchString(s) {
		return s
	}
	return ""
}
