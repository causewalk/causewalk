package diagnostics

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// maxRuleBytes bounds a single rule file.
const maxRuleBytes = 256 << 10

func isRuleFile(name string) bool {
	return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")
}

// LoadFS loads every *.yaml/*.yml rule under fsys. prefix names the source in
// errors and in Rule.Source (e.g. "builtin"). All invalid files are reported.
func LoadFS(fsys fs.FS, prefix string) ([]*Rule, error) {
	var (
		rules []*Rule
		errs  []error
	)
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isRuleFile(p) {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		r, err := parseBounded(prefix+":"+p, data)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		rules = append(rules, r)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := checkUnique(rules); err != nil {
		errs = append(errs, err)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules, errors.Join(errs...)
}

// LoadPaths loads rules from files and directories on disk (recursively).
func LoadPaths(paths []string) ([]*Rule, error) {
	var (
		rules []*Rule
		errs  []error
	)
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !info.IsDir() {
			r, err := loadFile(root)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			rules = append(rules, r)
			continue
		}
		rs, err := LoadFS(os.DirFS(root), filepath.ToSlash(filepath.Clean(root)))
		rules = append(rules, rs...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	if err := checkUnique(rules); err != nil {
		errs = append(errs, err)
	}
	return rules, errors.Join(errs...)
}

func loadFile(p string) (*Rule, error) {
	data, err := os.ReadFile(p) //nolint:gosec // user-specified rule file, read-only
	if err != nil {
		return nil, err
	}
	return parseBounded(path.Clean(filepath.ToSlash(p)), data)
}

func parseBounded(source string, data []byte) (*Rule, error) {
	if len(data) > maxRuleBytes {
		return nil, fmt.Errorf("%s: file too large (%d bytes, max %d)", source, len(data), maxRuleBytes)
	}
	return ParseRule(source, data)
}

func checkUnique(rules []*Rule) error {
	seen := map[string]string{}
	var errs []error
	for _, r := range rules {
		if prev, ok := seen[r.ID]; ok && prev != r.Source {
			errs = append(errs, fmt.Errorf("duplicate rule id %q in %s and %s", r.ID, prev, r.Source))
			continue
		}
		seen[r.ID] = r.Source
	}
	return errors.Join(errs...)
}
