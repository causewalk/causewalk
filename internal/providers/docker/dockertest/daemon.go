// Package dockertest provides a fake, in-process Docker daemon on a unix socket
// for tests. It serves canned JSON and records every request it receives.
package dockertest

import (
	"archive/tar"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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
	logs       map[string][]LogEntry     // by full container id
	tty        map[string]bool
	events     []map[string]any
	files      map[string]map[string]string // by full container id: path → content
	live       map[string]chan LogEntry     // by full container id: lines for followers
}

// LogEntry is a log line served by the fake daemon.
type LogEntry struct {
	At     time.Time
	Stream string // stdout | stderr
	Text   string
}

// eventBuffer mirrors dockerd's replay buffer size.
const eventBuffer = 256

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
		logs:    map[string][]LogEntry{},
		tty:     map[string]bool{},
		files:   map[string]map[string]string{},
		live:    map[string]chan LogEntry{},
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
	req := r.Method + " " + r.URL.Path
	if r.URL.RawQuery != "" {
		req += "?" + r.URL.RawQuery
	}
	d.requests = append(d.requests, req)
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
	case path == "/events":
		d.serveEvents(w, r)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/logs"):
		d.serveLogs(w, r, strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/logs"))
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive"):
		d.serveArchive(w, strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/archive"), r.URL.Query().Get("path"))
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		d.mu.Lock()
		found := d.inspect[d.fullID(id)]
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

// fullID resolves an id prefix or a container name, as dockerd does.
func (d *Daemon) fullID(ref string) string {
	for full := range d.inspect {
		if strings.HasPrefix(full, ref) {
			return full
		}
	}
	for _, c := range d.list {
		if ns, ok := c["Names"].([]string); ok && slices.Contains(ns, "/"+ref) {
			id, _ := c["Id"].(string)
			return id
		}
	}
	return ""
}

func (d *Daemon) serveLogs(w http.ResponseWriter, r *http.Request, id string) {
	d.mu.Lock()
	full := d.fullID(id)
	entries := append([]LogEntry(nil), d.logs[full]...)
	tty := d.tty[full]
	d.mu.Unlock()
	if full == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
		return
	}
	if since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64); err == nil {
		kept := entries[:0]
		for _, e := range entries {
			if e.At.Unix() >= since {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	if tail, err := strconv.Atoi(r.URL.Query().Get("tail")); err == nil && tail >= 0 && tail < len(entries) {
		entries = entries[len(entries)-tail:]
	}
	w.WriteHeader(http.StatusOK)
	timestamps := r.URL.Query().Get("timestamps") == "1"
	for _, e := range entries {
		writeLogEntry(w, e, tty, timestamps)
	}
	if r.URL.Query().Get("follow") != "1" {
		return
	}
	// Follow: serve lines given to Emit until EndFollow or the client leaves.
	live := d.liveChan(full)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	for {
		select {
		case e, ok := <-live:
			if !ok {
				return
			}
			writeLogEntry(w, e, tty, timestamps)
			if flusher != nil {
				flusher.Flush()
			}
		case <-r.Context().Done():
			return
		}
	}
}

func writeLogEntry(w http.ResponseWriter, e LogEntry, tty, timestamps bool) {
	line := e.Text + "\n"
	if timestamps {
		line = e.At.UTC().Format(time.RFC3339Nano) + " " + line
	}
	if tty {
		_, _ = w.Write([]byte(line))
		return
	}
	stream := byte(1)
	if e.Stream == "stderr" {
		stream = 2
	}
	// Split every line over two frames to exercise reassembly.
	half := len(line) / 2
	for _, part := range []string{line[:half], line[half:]} {
		hdr := make([]byte, 8)
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:], uint32(len(part))) //nolint:gosec // test data is small
		_, _ = w.Write(hdr)
		_, _ = w.Write([]byte(part))
	}
}

func (d *Daemon) liveChan(full string) chan LogEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	ch, ok := d.live[full]
	if !ok {
		ch = make(chan LogEntry, 100)
		d.live[full] = ch
	}
	return ch
}

// Emit sends log lines to the follower of the container with the given id
// prefix or name (GET …/logs?follow=1), queued if it has not connected yet.
func (d *Daemon) Emit(ref string, entries ...LogEntry) {
	d.mu.Lock()
	full := d.fullID(ref)
	d.mu.Unlock()
	ch := d.liveChan(full)
	for _, e := range entries {
		ch <- e
	}
}

// EndFollow ends the followed log of a container, as when it stops.
func (d *Daemon) EndFollow(ref string) {
	d.mu.Lock()
	full := d.fullID(ref)
	d.mu.Unlock()
	close(d.liveChan(full))
}

func (d *Daemon) serveEvents(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	until, err := strconv.ParseInt(r.URL.Query().Get("until"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "fake daemon requires until (would stream forever)"})
		return
	}
	d.mu.Lock()
	events := append([]map[string]any(nil), d.events...)
	d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	for _, e := range events {
		t, _ := e["time"].(int64)
		if t >= since && t <= until {
			_ = enc.Encode(e)
		}
	}
}

// AddLogs appends log lines to the container with the given id prefix.
func (d *Daemon) AddLogs(idPrefix string, tty bool, entries ...LogEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	full := d.fullID(idPrefix)
	d.logs[full] = append(d.logs[full], entries...)
	d.tty[full] = tty
	if cfg, ok := d.inspect[full]["Config"].(map[string]any); ok {
		cfg["Tty"] = tty // inspect must agree with the stream format
	}
}

// AddEvent records a container event (action like "die" or "health_status: unhealthy").
func (d *Daemon) AddEvent(idPrefix, action string, at time.Time, attrs map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, map[string]any{
		"Type": "container", "Action": action, "time": at.Unix(), "timeNano": at.UnixNano(),
		"Actor": map[string]any{"ID": d.fullID(idPrefix), "Attributes": attrs},
	})
	// Like dockerd, keep only the most recent 256 events for replay.
	if n := len(d.events); n > eventBuffer {
		d.events = d.events[n-eventBuffer:]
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
	// ProbeOutput overrides the last health probe output; StateError sets State.Error.
	ProbeOutput, StateError string
	// Env is Config.Env ("KEY=value"); Exposed lists "8080/tcp" specs.
	Env, Exposed []string
	// Networks maps a network name to its endpoint (IPAddress, Gateway, Aliases, DNSNames).
	Networks map[string]map[string]any
	// Pid is State.Pid of a running container.
	Pid int
	// NetworkMode is HostConfig.NetworkMode (default "bridge").
	NetworkMode string
	// Files are served by the archive endpoint: absolute path → content.
	Files map[string]string
	// ImageID is the top-level Image (sha256:…); Cmd is Config.Cmd.
	ImageID string
	Cmd     []string
	// Memory and NanoCPUs are HostConfig limits.
	Memory, NanoCPUs int64
	// Mounts are inspect Mounts ({"Type", "Source", "Name", "Destination", "RW"}).
	Mounts []map[string]any
	// Healthcheck is Config.Healthcheck ({"Test": [...], "Interval": ns, …}).
	Healthcheck map[string]any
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
		"OOMKilled": f.OOMKilled, "ExitCode": f.ExitCode, "Error": f.StateError,
		"StartedAt": "2026-12-09T08:00:00.123456789Z", "FinishedAt": "0001-01-01T00:00:00Z",
		"Pid": f.Pid,
	}
	if f.Health != "" {
		probe := f.ProbeOutput
		if probe == "" {
			probe = "  curl: (7) Failed to connect to localhost port 8080  \n"
		}
		state["Health"] = map[string]any{
			"Status": f.Health, "FailingStreak": 3,
			"Log": []map[string]any{{"ExitCode": 1, "Output": probe}},
		}
	}
	exposed := map[string]any{}
	for _, e := range f.Exposed {
		exposed[e] = map[string]any{}
	}
	ports := map[string]any{}
	for k, v := range f.Ports {
		ports[k] = v
	}
	mode := f.NetworkMode
	if mode == "" {
		mode = "bridge"
	}
	cfg := map[string]any{"Image": f.Image, "Labels": f.Labels, "Env": f.Env, "ExposedPorts": exposed, "Cmd": f.Cmd}
	if f.Healthcheck != nil {
		cfg["Healthcheck"] = f.Healthcheck
	}
	inspect := map[string]any{
		"Id": id, "Name": "/" + f.Name, "RestartCount": f.Restarts, "State": state, "Image": f.ImageID,
		"Config": cfg,
		"HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "unless-stopped"}, "NetworkMode": mode,
			"Memory": f.Memory, "NanoCpus": f.NanoCPUs},
		"NetworkSettings": map[string]any{"Ports": ports, "Networks": f.Networks},
		"Mounts":          f.Mounts,
	}
	d.AddContainer(summary, inspect)
	if f.Files != nil {
		d.mu.Lock()
		d.files[id] = f.Files
		d.mu.Unlock()
	}
}

// serveArchive returns a tar of the files under dir, rooted at its base name
// like dockerd does ("nginx/nginx.conf" for /etc/nginx).
func (d *Daemon) serveArchive(w http.ResponseWriter, id, dir string) {
	d.mu.Lock()
	full := d.fullID(id)
	files := d.files[full]
	d.mu.Unlock()
	if full == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "No such container: " + id})
		return
	}
	dir = strings.TrimSuffix(dir, "/")
	var names []string
	for p := range files {
		if strings.HasPrefix(p, dir+"/") {
			names = append(names, p)
		}
	}
	if len(names) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Could not find the file " + dir + " in container " + id})
		return
	}
	sort.Strings(names)
	w.Header().Set("Content-Type", "application/x-tar")
	w.WriteHeader(http.StatusOK)
	tw := tar.NewWriter(w)
	base := filepath.Base(dir)
	for _, p := range names {
		body := files[p]
		_ = tw.WriteHeader(&tar.Header{Name: base + strings.TrimPrefix(p, dir), Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
}

// Replace swaps a container registered with Add for f (same ID), so tests
// can change its state between scans.
func (d *Daemon) Replace(f Fixture) {
	id := f.ID + strings.Repeat("0", 64-len(f.ID))
	d.mu.Lock()
	d.list = slices.DeleteFunc(d.list, func(s map[string]any) bool { return s["Id"] == id })
	delete(d.inspect, id)
	d.mu.Unlock()
	d.Add(f)
}
