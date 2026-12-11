// Package plugin runs external plugins (ARCHITECTURE §15): it reads their
// manifests, checks that the user trusted them, starts them through
// internal/connection, answers their brokered host calls with the target's
// connection, and turns their reported findings into findings.
package plugin

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/connection"
)

// ManifestFile is the name of a plugin's manifest in its directory.
const ManifestFile = "plugin.yaml"

// Manifest is a plugin's plugin.yaml: who it is and everything it may ask
// the host for. Trusting a plugin trusts this file.
type Manifest struct {
	Name        string `yaml:"name"`
	Version     string `yaml:"version"`
	Description string `yaml:"description"`
	// Executable is a file name in the plugin directory.
	Executable string `yaml:"executable"`
	// Commands are allowlisted CommandIDs the plugin may run (host.run).
	Commands []string `yaml:"commands"`
	// DialPorts are the TCP ports of services the plugin may connect to.
	DialPorts []int `yaml:"dial_ports"`
	// Observations are the built-in observation kinds it receives.
	Observations []string `yaml:"observations"`
}

var (
	namePattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	kindPattern    = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,40}$`)
	filePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// reserved are names a plugin cannot take: built-in providers and the
// namespaces of built-in observation kinds.
var reserved = []string{
	"docker", "linux", "postgres", "redis", "endpoint", "nginx", "plugin",
	"container", "host", "systemd", "local", "causewalk", "builtin", "app", "correlation",
}

// ParseManifest reads and validates a manifest. Unknown fields are errors.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return Manifest{}, errors.New("empty manifest")
		}
		return Manifest{}, err
	}
	return m, m.Validate()
}

// Validate checks the manifest.
func (m Manifest) Validate() error {
	if !namePattern.MatchString(m.Name) {
		return fmt.Errorf("name %q: want 2-31 lower-case letters, digits or dashes, starting with a letter", m.Name)
	}
	if slices.Contains(reserved, m.Name) {
		return fmt.Errorf("name %q is reserved for a built-in provider", m.Name)
	}
	if m.Version != "" && !versionPattern.MatchString(m.Version) {
		return fmt.Errorf("version %q is not a version", m.Version)
	}
	if m.Executable == "" {
		return errors.New("executable is required")
	}
	if !filePattern.MatchString(m.Executable) {
		return fmt.Errorf("executable %q must be a file name in the plugin directory", m.Executable)
	}
	if m.Executable == ManifestFile {
		return errors.New("executable cannot be the manifest")
	}
	for _, c := range m.Commands {
		if !connection.Allowlisted(connection.CommandID(c)) {
			return fmt.Errorf("command %q is not an allowlisted Causewalk command", c)
		}
	}
	for _, p := range m.DialPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("dial port %d is out of range", p)
		}
	}
	for _, k := range m.Observations {
		if !kindPattern.MatchString(k) {
			return fmt.Errorf("observation kind %q is not a kind", k)
		}
	}
	return nil
}

// Capabilities describes in plain words what the manifest allows, for
// `plugin trust` and `plugin list`.
func (m Manifest) Capabilities() []string {
	var out []string
	if len(m.Commands) > 0 {
		out = append(out, fmt.Sprintf("run allowlisted commands on targets: %v", m.Commands))
	}
	if len(m.DialPorts) > 0 {
		out = append(out, fmt.Sprintf("open TCP connections to these ports of discovered services: %v", m.DialPorts))
	}
	if len(m.Observations) > 0 {
		out = append(out, fmt.Sprintf("read these observations (redacted): %v", m.Observations))
	}
	out = append(out, "read the list of services of each scanned target (names, images, labels)")
	return out
}
