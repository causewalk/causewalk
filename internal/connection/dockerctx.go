package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DockerEndpoint is a resolved Docker daemon address.
type DockerEndpoint struct {
	// Context is the Docker context name, or "" when DOCKER_HOST is used.
	Context string `json:"context,omitempty"`
	// Host is the daemon URL, e.g. "unix:///var/run/docker.sock".
	Host string `json:"host"`
	// Source explains how the endpoint was chosen.
	Source string `json:"source"`
}

// Network and Address return the dial parameters for the endpoint.
func (e DockerEndpoint) Network() (network, address string, err error) {
	u, err := url.Parse(e.Host)
	if err != nil {
		return "", "", fmt.Errorf("parse docker host %q: %w", e.Host, err)
	}
	switch u.Scheme {
	case "unix":
		return "unix", u.Path, nil
	case "ssh":
		return "", "", fmt.Errorf("docker host %q uses SSH; scan it as an SSH target (-t user@host), which StackDoctor does by itself for -t/--context/--env", e.Host)
	case "tcp", "http", "https":
		return "", "", fmt.Errorf("docker host %q uses TCP; TCP/TLS endpoints are not supported yet", e.Host)
	case "npipe":
		return "", "", fmt.Errorf("docker host %q uses a Windows named pipe; not supported yet", e.Host)
	default:
		return "", "", fmt.Errorf("unsupported docker host %q", e.Host)
	}
}

// DockerEnv is the environment used to resolve the Docker endpoint.
// It is a struct so that resolution is testable without touching the real machine.
type DockerEnv struct {
	Getenv func(string) string
	Home   string
	FS     fs.StatFS // rooted at "/"; paths are passed without the leading slash
}

// OSDockerEnv returns the DockerEnv of the current process.
func OSDockerEnv() (DockerEnv, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return DockerEnv{}, fmt.Errorf("find home directory: %w", err)
	}
	rootFS, ok := os.DirFS("/").(fs.StatFS)
	if !ok {
		return DockerEnv{}, errors.New("os.DirFS does not implement fs.StatFS")
	}
	return DockerEnv{Getenv: os.Getenv, Home: home, FS: rootFS}, nil
}

const defaultDockerHost = "unix:///var/run/docker.sock"

// wellKnownSockets are probed when the default context's socket does not exist.
// Paths are relative to $HOME.
var wellKnownSockets = []struct{ name, path string }{
	{"Docker Desktop", ".docker/run/docker.sock"},
	{"OrbStack", ".orbstack/run/docker.sock"},
	{"Colima", ".colima/default/docker.sock"},
	{"Colima", ".colima/docker.sock"},
	{"Rancher Desktop", ".rd/docker.sock"},
}

// ResolveDockerEndpoint finds the Docker daemon the docker CLI would use,
// following the CLI's precedence:
//
//  1. DOCKER_HOST
//  2. DOCKER_CONTEXT
//  3. currentContext in $DOCKER_CONFIG/config.json (default ~/.docker)
//  4. the default socket, then well-known sockets of Docker Desktop, OrbStack,
//     Colima and Rancher Desktop.
//
// contextOverride, if not empty, replaces steps 1–3 (the --context flag).
func ResolveDockerEndpoint(env DockerEnv, contextOverride string) (DockerEndpoint, error) {
	configDir := env.Getenv("DOCKER_CONFIG")
	if configDir == "" {
		configDir = filepath.Join(env.Home, ".docker")
	}

	name, source := contextOverride, "--context flag"
	if name == "" {
		if h := env.Getenv("DOCKER_HOST"); h != "" {
			return DockerEndpoint{Host: h, Source: "DOCKER_HOST"}, nil
		}
		name, source = env.Getenv("DOCKER_CONTEXT"), "DOCKER_CONTEXT"
	}
	if name == "" {
		var err error
		name, err = currentContext(env, configDir)
		if err != nil {
			return DockerEndpoint{}, err
		}
		source = "docker config currentContext"
	}

	if name != "" && name != "default" {
		host, err := contextHost(env, configDir, name)
		if err != nil {
			return DockerEndpoint{}, err
		}
		return DockerEndpoint{Context: name, Host: host, Source: source}, nil
	}

	if exists(env, "/var/run/docker.sock") {
		return DockerEndpoint{Context: "default", Host: defaultDockerHost, Source: "default socket"}, nil
	}
	for _, s := range wellKnownSockets {
		p := filepath.Join(env.Home, s.path)
		if exists(env, p) {
			return DockerEndpoint{Context: "default", Host: "unix://" + p, Source: s.name + " socket"}, nil
		}
	}
	return DockerEndpoint{Context: "default", Host: defaultDockerHost, Source: "default socket (not found)"}, nil
}

func currentContext(env DockerEnv, configDir string) (string, error) {
	b, err := fs.ReadFile(env.FS, rel(filepath.Join(configDir, "config.json")))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read docker config: %w", err)
	}
	var cfg struct {
		CurrentContext string `json:"currentContext"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", fmt.Errorf("parse docker config %s: %w", filepath.Join(configDir, "config.json"), err)
	}
	return cfg.CurrentContext, nil
}

// contextHost reads the docker endpoint of a named context. The docker CLI stores
// context metadata in contexts/meta/<sha256(name)>/meta.json.
func contextHost(env DockerEnv, configDir, name string) (string, error) {
	sum := sha256.Sum256([]byte(name))
	path := filepath.Join(configDir, "contexts", "meta", hex.EncodeToString(sum[:]), "meta.json")
	b, err := fs.ReadFile(env.FS, rel(path))
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("docker context %q not found (run `docker context ls`)", name)
	}
	if err != nil {
		return "", fmt.Errorf("read docker context %q: %w", name, err)
	}
	var meta struct {
		Endpoints map[string]struct {
			Host string `json:"Host"`
		} `json:"Endpoints"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", fmt.Errorf("parse docker context %q: %w", name, err)
	}
	host := meta.Endpoints["docker"].Host
	if host == "" {
		return "", fmt.Errorf("docker context %q has no docker endpoint", name)
	}
	return host, nil
}

// DockerContext is a context of the docker CLI, as `docker context ls` shows it.
type DockerContext struct {
	Name        string
	Description string
	// Host is the docker endpoint, e.g. "unix:///…/docker.sock" or "ssh://user@host".
	Host string
}

// ListDockerContexts reads the contexts the docker CLI knows from
// $DOCKER_CONFIG/contexts/meta (default ~/.docker), sorted by name, and the
// current context ("" when none is set). It only reads files: the built-in
// "default" context has no metadata and is not listed. Unreadable entries are
// returned as errors next to the contexts that could be read.
func ListDockerContexts(env DockerEnv) ([]DockerContext, string, []error) {
	configDir := env.Getenv("DOCKER_CONFIG")
	if configDir == "" {
		configDir = filepath.Join(env.Home, ".docker")
	}
	current, err := currentContext(env, configDir)
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	metaDir := filepath.Join(configDir, "contexts", "meta")
	entries, err := fs.ReadDir(env.FS, rel(metaDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, current, errs
	}
	if err != nil {
		return nil, current, append(errs, fmt.Errorf("read docker contexts: %w", err))
	}
	var out []DockerContext
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(metaDir, e.Name(), "meta.json")
		b, err := fs.ReadFile(env.FS, rel(path))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("read docker context %s: %w", path, err))
			continue
		}
		var meta struct {
			Name     string `json:"Name"`
			Metadata struct {
				Description string `json:"Description"`
			} `json:"Metadata"`
			Endpoints map[string]struct {
				Host string `json:"Host"`
			} `json:"Endpoints"`
		}
		if err := json.Unmarshal(b, &meta); err != nil || meta.Name == "" {
			errs = append(errs, fmt.Errorf("parse docker context %s: invalid metadata", path))
			continue
		}
		out = append(out, DockerContext{Name: meta.Name, Description: meta.Metadata.Description, Host: meta.Endpoints["docker"].Host})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, current, errs
}

func exists(env DockerEnv, path string) bool {
	_, err := env.FS.Stat(rel(path))
	return err == nil
}

// rel converts an absolute path to the form fs.FS expects ("var/run/docker.sock").
func rel(p string) string { return strings.TrimPrefix(filepath.ToSlash(p), "/") }
