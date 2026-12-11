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
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/model"
)

// ProviderNames are the providers a target may restrict itself to.
var ProviderNames = []string{"docker", "linux", "postgres", "redis", "endpoint", "kubernetes"}

// WorkspaceFile is the name of the workspace file, found by walking up from
// the working directory like .git.
const WorkspaceFile = "causewalk.yaml"

// Limits for workspace settings.
const (
	MinTimeout     = time.Second
	MaxTimeout     = 10 * time.Minute
	MaxConcurrency = 32
)

// Workspace is a parsed causewalk.yaml. It only says which targets exist
// and how to reach them; it holds no secrets, and nothing in it is used
// unless the user selects an environment (--env) or a target by name (-t).
type Workspace struct {
	// Path is the file it was read from.
	Path         string
	Name         string
	Settings     model.Settings
	Environments []Environment
}

// Environment is a named group of targets.
type Environment struct {
	Name    string
	Entries []Entry
}

// Entry is one target of an environment: either a full definition (Target
// set) or a reference (Ref) resolved like `-t`: a saved target, an
// ~/.ssh/config alias, user@host[:port] or "local".
type Entry struct {
	Target *model.Target
	Ref    string
	Line   int
}

// Env returns the environment with the given name.
func (w Workspace) Env(name string) (Environment, bool) {
	for _, e := range w.Environments {
		if e.Name == name {
			return e, true
		}
	}
	return Environment{}, false
}

// EnvNames lists environment names in file order.
func (w Workspace) EnvNames() []string {
	out := make([]string, len(w.Environments))
	for i, e := range w.Environments {
		out[i] = e.Name
	}
	return out
}

// FindWorkspace walks up from dir to the filesystem root and returns the
// first causewalk.yaml, or "" when there is none.
func FindWorkspace(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for {
		p := filepath.Join(dir, WorkspaceFile)
		info, err := os.Stat(p)
		if err == nil && info.Mode().IsRegular() {
			return p, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("look for %s: %w", WorkspaceFile, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

// LoadWorkspace reads and validates a workspace file. Errors name the file
// and line.
func LoadWorkspace(path string) (Workspace, error) {
	b, err := os.ReadFile(path) //nolint:gosec // a file the user pointed at or that sits above their working directory
	if err != nil {
		return Workspace{}, fmt.Errorf("read workspace: %w", err)
	}
	return ParseWorkspace(path, b)
}

type rawWorkspace struct {
	Workspace    string      `yaml:"workspace"`
	Settings     rawSettings `yaml:"settings"`
	Environments yaml.Node   `yaml:"environments"`
}

type rawSettings struct {
	Timeout     string `yaml:"timeout"`
	Concurrency *int   `yaml:"concurrency"`
}

type rawTarget struct {
	Name       string                  `yaml:"name"`
	SSH        string                  `yaml:"ssh"`
	Context    string                  `yaml:"context"`
	Local      bool                    `yaml:"local"`
	Providers  []string                `yaml:"providers"`
	Postgres   []model.PostgresAccess  `yaml:"postgres"`
	Redis      []model.RedisAccess     `yaml:"redis"`
	Services   []model.ServiceSpec     `yaml:"services"`
	Kubernetes *model.KubernetesAccess `yaml:"kubernetes"`
}

// ParseWorkspace parses workspace file content; path is used in errors.
func ParseWorkspace(path string, b []byte) (Workspace, error) {
	fail := func(line int, format string, args ...any) error {
		if line > 0 {
			return fmt.Errorf("%s:%d: %s", path, line, fmt.Sprintf(format, args...))
		}
		return fmt.Errorf("%s: %s", path, fmt.Sprintf(format, args...))
	}

	var raw rawWorkspace
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return Workspace{}, fail(0, "file is empty")
		}
		return Workspace{}, fmt.Errorf("%s: %w", path, err)
	}

	w := Workspace{Path: path, Name: raw.Workspace, Settings: model.DefaultSettings()}
	if w.Name == "" {
		return Workspace{}, fail(0, "missing `workspace: <name>`")
	}
	if err := model.ValidateName("workspace", w.Name); err != nil {
		return Workspace{}, fail(0, "%v", err)
	}
	if raw.Settings.Timeout != "" {
		d, err := time.ParseDuration(raw.Settings.Timeout)
		if err != nil || d < MinTimeout || d > MaxTimeout {
			return Workspace{}, fail(0, "settings.timeout %q: want a duration between %s and %s, e.g. 20s", raw.Settings.Timeout, MinTimeout, MaxTimeout)
		}
		w.Settings.Timeout = model.Duration(d)
	}
	if c := raw.Settings.Concurrency; c != nil {
		if *c < 1 || *c > MaxConcurrency {
			return Workspace{}, fail(0, "settings.concurrency %d: want 1 to %d", *c, MaxConcurrency)
		}
		w.Settings.Concurrency = *c
	}

	envs := &raw.Environments
	if envs.Kind == 0 {
		return Workspace{}, fail(0, "no environments defined")
	}
	if envs.Kind != yaml.MappingNode {
		return Workspace{}, fail(envs.Line, "environments must be a mapping of name → {targets: [...]}")
	}
	seenEnv := map[string]bool{}
	for i := 0; i+1 < len(envs.Content); i += 2 {
		key, val := envs.Content[i], envs.Content[i+1]
		name := key.Value
		if err := model.ValidateName("environment", name); err != nil {
			return Workspace{}, fail(key.Line, "%v", err)
		}
		if seenEnv[name] {
			return Workspace{}, fail(key.Line, "environment %s is defined twice", name)
		}
		seenEnv[name] = true

		// Walk the original nodes (not a re-decoded copy) to keep file line numbers.
		if val.Kind != yaml.MappingNode {
			return Workspace{}, fail(val.Line, "environment %s must be a mapping with targets: [...]", name)
		}
		var targets *yaml.Node
		for k := 0; k+1 < len(val.Content); k += 2 {
			if val.Content[k].Value != "targets" {
				return Workspace{}, fail(val.Content[k].Line, "environment %s: unknown field %s (want targets)", name, val.Content[k].Value)
			}
			targets = val.Content[k+1]
		}
		if targets == nil || len(targets.Content) == 0 {
			return Workspace{}, fail(val.Line, "environment %s has no targets", name)
		}
		if targets.Kind != yaml.SequenceNode {
			return Workspace{}, fail(targets.Line, "environment %s: targets must be a list", name)
		}
		env := Environment{Name: name}
		for j, n := range targets.Content {
			entry, err := parseEntry(n)
			if err != nil {
				return Workspace{}, fail(n.Line, "environment %s, target %d: %v", name, j+1, err)
			}
			if entry.Target != nil {
				entry.Target.Environment = name
			}
			env.Entries = append(env.Entries, entry)
		}
		w.Environments = append(w.Environments, env)
	}
	return w, nil
}

func parseEntry(n *yaml.Node) (Entry, error) {
	e := Entry{Line: n.Line}
	if n.Kind == yaml.ScalarNode {
		if n.Value == "" {
			return e, errors.New("empty target")
		}
		e.Ref = n.Value
		return e, nil
	}
	var rt rawTarget
	if err := decodeStrict(n, &rt); err != nil {
		return e, err
	}
	set := 0
	t := model.Target{Name: rt.Name, Providers: rt.Providers, Postgres: rt.Postgres, Redis: rt.Redis, Services: rt.Services, Kubernetes: rt.Kubernetes}
	if rt.SSH != "" {
		set++
		t.Connection = model.ConnectionSpec{Type: model.ConnSSH, Host: rt.SSH}
	}
	if rt.Context != "" {
		set++
		t.Connection = model.ConnectionSpec{Type: model.ConnDockerContext, Context: rt.Context}
	}
	if rt.Local {
		set++
		t.Connection = model.ConnectionSpec{Type: model.ConnLocal}
		if t.Name == "" {
			t.Name = "local"
		}
	}
	if set != 1 {
		return e, errors.New("set exactly one of ssh, context or local: true")
	}
	if t.Name == "" {
		return e, errors.New("missing name")
	}
	if t.Name == "local" && t.Connection.Type != model.ConnLocal {
		return e, errors.New(`"local" is reserved for this machine`)
	}
	for _, p := range t.Providers {
		if !slices.Contains(ProviderNames, p) {
			return e, fmt.Errorf("unknown provider %q (want %s)", p, strings.Join(ProviderNames, ", "))
		}
	}
	if err := CheckTarget(t); err != nil {
		return e, err
	}
	e.Target = &t
	return e, nil
}

// decodeStrict decodes a node rejecting unknown fields (yaml.Node.Decode
// does not support KnownFields).
func decodeStrict(n *yaml.Node, out any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return stripLine(err)
	}
	return nil
}

// stripLine drops yaml's "line N: " prefix from re-encoded nodes, whose line
// numbers are relative to the fragment, not the file.
func stripLine(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) || len(te.Errors) == 0 {
		return err
	}
	msg := te.Errors[0]
	if strings.HasPrefix(msg, "line ") {
		if _, rest, ok := strings.Cut(msg, ": "); ok {
			msg = rest
		}
	}
	return errors.New(msg)
}
