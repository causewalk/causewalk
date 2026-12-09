// Package dockertest provides a fake, in-process Docker daemon on a unix socket
// for tests. It serves canned JSON and records every request it receives.
package dockertest

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// Daemon is a fake Docker daemon.
type Daemon struct {
	// Socket is the absolute path of the unix socket.
	Socket string

	mu         sync.Mutex
	requests   []string // "METHOD path"
	apiVersion string
	version    map[string]any
	list       []map[string]any
	inspect    map[string]map[string]any // by full container id
}

var versionPrefix = regexp.MustCompile(`^/v[0-9.]+`)

// New starts a fake daemon; it is stopped when the test ends.
func New(t testing.TB) *Daemon {
	t.Helper()
	// Unix socket paths are limited to ~104 bytes on macOS, so avoid t.TempDir().
	dir, err := os.MkdirTemp("", "sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	d := &Daemon{
		Socket:     filepath.Join(dir, "docker.sock"),
		apiVersion: "1.47",
		version: map[string]any{
			"Version": "27.4.0", "ApiVersion": "1.47", "MinAPIVersion": "1.24",
			"Os": "linux", "Arch": "arm64", "Platform": map[string]any{"Name": "Docker Engine - Community"},
		},
		inspect: map[string]map[string]any{},
	}
	l, err := net.Listen("unix", d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(d.serve)} //nolint:gosec // test server on a private socket
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

// Host returns the DOCKER_HOST value for the daemon.
func (d *Daemon) Host() string { return "unix://" + d.Socket }

// AddContainer registers a container: summary is an item of GET /containers/json,
// inspect is GET /containers/{id}/json (nil makes inspect return 404).
func (d *Daemon) AddContainer(summary, inspect map[string]any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.list = append(d.list, summary)
	if inspect != nil {
		d.inspect[summary["Id"].(string)] = inspect
	}
}

// Requests returns the requests received so far as "METHOD path".
func (d *Daemon) Requests() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.requests...)
}

func (d *Daemon) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.requests = append(d.requests, r.Method+" "+r.URL.Path)
	d.mu.Unlock()

	w.Header().Set("Api-Version", d.apiVersion)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "fake daemon is read-only"})
		return
	}
	path := versionPrefix.ReplaceAllString(r.URL.Path, "")
	switch {
	case path == "/_ping":
		_, _ = w.Write([]byte("OK"))
	case path == "/version":
		writeJSON(w, http.StatusOK, d.version)
	case path == "/containers/json":
		d.mu.Lock()
		list := d.list
		if r.URL.Query().Get("all") != "1" {
			list = nil
			for _, c := range d.list {
				if c["State"] == "running" {
					list = append(list, c)
				}
			}
		}
		d.mu.Unlock()
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, list)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		d.mu.Lock()
		var found map[string]any
		for full, c := range d.inspect {
			if strings.HasPrefix(full, id) {
				found = c
			}
		}
		d.mu.Unlock()
		if found == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
			return
		}
		writeJSON(w, http.StatusOK, found)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "page not found"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Fixture builds a matching summary/inspect pair for common test containers.
type Fixture struct {
	ID, Name, Image, Status string // Status: running | restarting | exited
	Health                  string // "" | healthy | unhealthy
	ExitCode, Restarts      int
	OOMKilled               bool
	Labels                  map[string]string
	Ports                   map[string][]map[string]string // "5432/tcp" → [{"HostIp":..,"HostPort":..}]
}

// Add registers the fixture with the daemon.
func (d *Daemon) Add(f Fixture) {
	id := f.ID + strings.Repeat("0", 64-len(f.ID))
	summary := map[string]any{
		"Id": id, "Names": []string{"/" + f.Name}, "Image": f.Image,
		"State": f.Status, "Status": f.Status, "Labels": f.Labels,
	}
	state := map[string]any{
		"Status": f.Status, "Running": f.Status == "running", "Restarting": f.Status == "restarting",
		"OOMKilled": f.OOMKilled, "ExitCode": f.ExitCode, "Error": "",
		"StartedAt": "2026-12-09T08:00:00.123456789Z", "FinishedAt": "0001-01-01T00:00:00Z",
	}
	if f.Health != "" {
		state["Health"] = map[string]any{
			"Status": f.Health, "FailingStreak": 3,
			"Log": []map[string]any{{"ExitCode": 1, "Output": "  curl: (7) Failed to connect to localhost port 8080  \n"}},
		}
	}
	ports := map[string]any{}
	for k, v := range f.Ports {
		ports[k] = v
	}
	inspect := map[string]any{
		"Id": id, "Name": "/" + f.Name, "RestartCount": f.Restarts, "State": state,
		"Config":          map[string]any{"Image": f.Image, "Labels": f.Labels},
		"HostConfig":      map[string]any{"RestartPolicy": map[string]any{"Name": "unless-stopped"}},
		"NetworkSettings": map[string]any{"Ports": ports},
	}
	d.AddContainer(summary, inspect)
}
