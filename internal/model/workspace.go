package model

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// namePattern constrains workspace, environment, target and service names.
// Names end up in ServiceIDs, file paths and CLI arguments, so keep them boring.
var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// ValidateName reports whether s is a valid Causewalk name.
func ValidateName(kind, s string) error {
	if !namePattern.MatchString(s) {
		return fmt.Errorf("invalid %s name %q: use letters, digits, '.', '_' or '-' (max 128, must start alphanumeric)", kind, s)
	}
	return nil
}

// Workspace is a project or a whole infrastructure, usually defined by causewalk.yaml.
type Workspace struct {
	Name         string        `json:"name" yaml:"workspace"`
	Environments []Environment `json:"environments,omitempty" yaml:"-"`
	Settings     Settings      `json:"settings" yaml:"settings"`
}

// Environment is a named group of targets (development, test, production…).
type Environment struct {
	Name    string   `json:"name" yaml:"name"`
	Targets []Target `json:"targets,omitempty" yaml:"targets"`
}

// Target is a server, VM or Docker host Causewalk connects to.
type Target struct {
	Name        string         `json:"name" yaml:"name"`
	Environment string         `json:"environment,omitempty" yaml:"-"`
	Connection  ConnectionSpec `json:"connection" yaml:"connection"`
	// Providers enabled for this target; empty means auto-detect.
	Providers []string `json:"providers,omitempty" yaml:"providers,omitempty"`
	// Services are services that are not containers: PostgreSQL or Redis
	// installed on the host, HTTP health endpoints.
	Services []ServiceSpec `json:"services,omitempty" yaml:"services,omitempty"`
	// Postgres says how to log in to the target's PostgreSQL services.
	Postgres []PostgresAccess `json:"postgres,omitempty" yaml:"postgres,omitempty"`
	// Redis says how to log in to the target's Redis services (default: no password).
	Redis []RedisAccess `json:"redis,omitempty" yaml:"redis,omitempty"`
	// Kubernetes makes the target a cluster, read with kubectl.
	Kubernetes *KubernetesAccess `json:"kubernetes,omitempty" yaml:"kubernetes,omitempty"`
}

// Validate checks the target definition for structural errors.
func (t Target) Validate() error {
	if err := ValidateName("target", t.Name); err != nil {
		return err
	}
	if err := t.Connection.Validate(); err != nil {
		return fmt.Errorf("target %s: %w", t.Name, err)
	}
	seenSvc := map[string]bool{}
	for _, s := range t.Services {
		if err := s.Validate(); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if seenSvc[s.Name] {
			return fmt.Errorf("target %s: service %s is defined twice", t.Name, s.Name)
		}
		seenSvc[s.Name] = true
	}
	seen := map[string]bool{}
	for _, a := range t.Postgres {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if seen[a.Service] {
			return fmt.Errorf("target %s: postgres service %s is listed twice", t.Name, a.Service)
		}
		seen[a.Service] = true
	}
	if t.Kubernetes != nil {
		if err := t.Kubernetes.Validate(); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if t.Connection.Type == ConnDockerContext {
			return fmt.Errorf("target %s: kubernetes needs a local or ssh target (kubectl runs there), not a Docker context", t.Name)
		}
	}
	seenRedis := map[string]bool{}
	for _, a := range t.Redis {
		if err := a.Validate(); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
		if seenRedis[a.Service] {
			return fmt.Errorf("target %s: redis service %s is listed twice", t.Name, a.Service)
		}
		seenRedis[a.Service] = true
	}
	return nil
}

// ConnectionSpec describes how to reach a target. It never holds secrets.
type ConnectionSpec struct {
	Type ConnectionType `json:"type" yaml:"type"`
	// Host is an SSH alias from ~/.ssh/config or user@host[:port] (ssh only).
	Host string `json:"host,omitempty" yaml:"host,omitempty"`
	// Context is a Docker context name (docker-context only).
	Context string `json:"context,omitempty" yaml:"context,omitempty"`
}

// Validate checks that the fields required by the connection type are set.
func (c ConnectionSpec) Validate() error {
	switch c.Type {
	case ConnLocal:
		return nil
	case ConnSSH:
		if c.Host == "" {
			return errors.New("ssh connection requires host")
		}
		return nil
	case ConnDockerContext:
		if c.Context == "" {
			return errors.New("docker-context connection requires context")
		}
		return nil
	default:
		return fmt.Errorf("unknown connection type %q", c.Type)
	}
}

// Settings are workspace-wide engine settings.
type Settings struct {
	ReadOnly      bool     `json:"read_only" yaml:"read_only"`
	RedactSecrets bool     `json:"redact_secrets" yaml:"redact_secrets"`
	Timeout       Duration `json:"timeout" yaml:"timeout"`
	Concurrency   int      `json:"concurrency" yaml:"concurrency"`
}

// DefaultSettings returns the safe defaults described in the PRD.
func DefaultSettings() Settings {
	return Settings{
		ReadOnly:      true,
		RedactSecrets: true,
		Timeout:       Duration(10 * time.Second),
		Concurrency:   4,
	}
}

// Duration is a time.Duration that serialises as a Go duration string ("10s").
type Duration time.Duration

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// String returns the Go duration string.
func (d Duration) String() string { return time.Duration(d).String() }

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", b, err)
	}
	if v < 0 {
		return fmt.Errorf("invalid duration %q: must not be negative", b)
	}
	*d = Duration(v)
	return nil
}
