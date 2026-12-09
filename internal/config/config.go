// Package config reads and writes the user config file
// ($XDG_CONFIG_HOME/stackdoctor/config.yaml), which holds the targets added
// with `stackdoctor target add`. It never holds secrets.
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

	"go.yaml.in/yaml/v3"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// File is the user config.
type File struct {
	Targets []model.Target `yaml:"targets"`
}

// Path returns the user config path: $XDG_CONFIG_HOME/stackdoctor/config.yaml,
// or ~/.config/stackdoctor/config.yaml.
func Path(getenv func(string) string, home string) string {
	if x := getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "stackdoctor", "config.yaml")
	}
	return filepath.Join(home, ".config", "stackdoctor", "config.yaml")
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
	for _, t := range f.Targets {
		if err := t.Validate(); err != nil {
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
		return fmt.Errorf("target %s already exists; remove it first with `stackdoctor target remove %s`", t.Name, t.Name)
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
	buf.WriteString("# StackDoctor user config. Edit with `stackdoctor target add|remove`.\n")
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
