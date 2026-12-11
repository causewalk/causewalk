// Package config reads and writes the user config file
// ($XDG_CONFIG_HOME/causewalk/config.yaml), which holds the targets added
// with `causewalk target add`. It never holds secrets.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/security"
)

// File is the user config.
type File struct {
	Targets []model.Target `yaml:"targets"`
	// Local holds services and logins for this machine (target "local"),
	// which is not a saved target.
	Local LocalTarget `yaml:"local,omitempty"`
	// Plugins are the plugins the user trusted (`causewalk plugin trust`),
	// by name. Nothing else may make a plugin run.
	Plugins map[string]TrustedPlugin `yaml:"plugins,omitempty"`
	// RuleRepos are the community rule repositories the user trusted
	// (`causewalk rules add|trust`), by name.
	RuleRepos map[string]TrustedRuleRepo `yaml:"rule_repos,omitempty"`
}

// TrustedRuleRepo pins a rule repository: its path, the digest of all its
// rule files and of each rule's file (rule ID → hex SHA-256). Commit is the
// git commit at trust time, for information only.
type TrustedRuleRepo struct {
	Path      string            `yaml:"path"`
	Commit    string            `yaml:"commit,omitempty"`
	Digest    string            `yaml:"digest"`
	Rules     map[string]string `yaml:"rules"`
	TrustedAt time.Time         `yaml:"trusted_at"`
}

// TrustedPlugin records what the user accepted: the SHA-256 of every plugin
// file (relative path → hex digest) at the time of trust.
type TrustedPlugin struct {
	Version   string            `yaml:"version,omitempty"`
	Digests   map[string]string `yaml:"digests"`
	TrustedAt time.Time         `yaml:"trusted_at"`
}

// PluginsDir is where plugins are installed, next to the config file.
func PluginsDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "plugins")
}

// LocalTarget is what the user configured for this machine.
type LocalTarget struct {
	Services []model.ServiceSpec    `yaml:"services,omitempty"`
	Postgres []model.PostgresAccess `yaml:"postgres,omitempty"`
	Redis    []model.RedisAccess    `yaml:"redis,omitempty"`
}

// IsZero lets yaml omit an empty local section.
func (l LocalTarget) IsZero() bool {
	return len(l.Services) == 0 && len(l.Postgres) == 0 && len(l.Redis) == 0
}

// LocalName is the reserved name of this machine.
const LocalName = "local"

// LocalTarget returns this machine as a target, with what the user configured for it.
func (f File) LocalTarget() model.Target {
	return model.Target{Name: LocalName, Connection: model.ConnectionSpec{Type: model.ConnLocal},
		Services: f.Local.Services, Postgres: f.Local.Postgres, Redis: f.Local.Redis}
}

// Edit applies fn to the saved target name, or to this machine for "local",
// and validates the result.
func (f *File) Edit(name string, fn func(*model.Target) error) error {
	if name == LocalName {
		t := f.LocalTarget()
		if err := fn(&t); err != nil {
			return err
		}
		if err := CheckTarget(t); err != nil {
			return err
		}
		f.Local = LocalTarget{Services: t.Services, Postgres: t.Postgres, Redis: t.Redis}
		return nil
	}
	i := slices.IndexFunc(f.Targets, func(t model.Target) bool { return t.Name == name })
	if i < 0 {
		return fmt.Errorf("no saved target named %s (add it with `causewalk target add`, or use local)", name)
	}
	t := f.Targets[i]
	if err := fn(&t); err != nil {
		return err
	}
	if err := CheckTarget(t); err != nil {
		return err
	}
	f.Targets[i] = t
	return nil
}

// CheckTarget validates a target and refuses service URLs that look like
// they carry a secret (?token=…): config files hold no secrets, and
// snapshots store targets as they are.
func CheckTarget(t model.Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	for _, s := range t.Services {
		if s.URL != "" && security.String(s.URL) != s.URL {
			return fmt.Errorf("target %s: service %s: the URL looks like it contains a secret; Causewalk sends no credentials, use an unauthenticated health URL", t.Name, s.Name)
		}
	}
	return nil
}

// Path returns the user config path: $XDG_CONFIG_HOME/causewalk/config.yaml,
// or ~/.config/causewalk/config.yaml.
func Path(getenv func(string) string, home string) string {
	if x := getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "causewalk", "config.yaml")
	}
	return filepath.Join(home, ".config", "causewalk", "config.yaml")
}

// Load reads the config; a missing file is an empty config.
func Load(path string) (File, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the user's own config file
	if errors.Is(err, fs.ErrNotExist) {
		return File{}, nil
	}
	if err != nil {
		return File{}, fmt.Errorf("read config: %w", err)
	}
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) { // empty file: empty config
		return File{}, fmt.Errorf("parse %s: %w", path, err)
	}
	seen := map[string]bool{}
	if err := CheckTarget(f.LocalTarget()); err != nil {
		return File{}, fmt.Errorf("%s: local: %w", path, err)
	}
	for _, t := range f.Targets {
		if err := CheckTarget(t); err != nil {
			return File{}, fmt.Errorf("%s: %w", path, err)
		}
		if seen[t.Name] {
			return File{}, fmt.Errorf("%s: target %s is defined twice", path, t.Name)
		}
		seen[t.Name] = true
	}
	return f, nil
}

// Find returns the target with the given name.
func (f File) Find(name string) (model.Target, bool) {
	for _, t := range f.Targets {
		if t.Name == name {
			return t, true
		}
	}
	return model.Target{}, false
}

// Add appends a target; names are unique.
func (f *File) Add(t model.Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.Name == "local" {
		return errors.New(`"local" is reserved for this machine`)
	}
	if _, ok := f.Find(t.Name); ok {
		return fmt.Errorf("target %s already exists; remove it first with `causewalk target remove %s`", t.Name, t.Name)
	}
	f.Targets = append(f.Targets, t)
	return nil
}

// Remove deletes a target by name.
func (f *File) Remove(name string) error {
	i := slices.IndexFunc(f.Targets, func(t model.Target) bool { return t.Name == name })
	if i < 0 {
		return fmt.Errorf("no target named %s", name)
	}
	f.Targets = slices.Delete(f.Targets, i, i+1)
	return nil
}

// Save writes the config atomically with mode 0600.
func (f File) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	var buf bytes.Buffer
	buf.WriteString("# Causewalk user config. Edit with `causewalk target add|remove`, `causewalk plugin trust|untrust`, `causewalk rules add|trust|remove`.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(f); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write config: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
