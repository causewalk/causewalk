package snapshot

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// Version is the snapshot file format version.
const Version = 1

// Ext is the file extension of a stored snapshot (gzip-compressed JSON).
const Ext = ".json.gz"

// DefaultWorkspace is the directory of snapshots taken outside a workspace.
const DefaultWorkspace = "default"

// Snapshot is a stored, redacted report.
type Snapshot struct {
	SnapshotVersion int       `json:"snapshot_version"`
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"created_at"`
	// Targets are the targets as they were reached (connection type and
	// destination, e.g. user@host), so `diff NAME` can scan the same hosts
	// again. Destinations only: no credentials exist in a target.
	Targets []model.Target `json:"targets,omitempty"`
	Report  model.Report   `json:"report"`
}

// Workspace returns the directory name the snapshot is stored under.
func (s Snapshot) Workspace() string {
	if s.Report.Workspace != "" {
		return s.Report.Workspace
	}
	return DefaultWorkspace
}

// Dropped observation kinds: snapshots record configuration and state, not
// what happened in a time window (logs, events, journal) or who was connected
// (PostgreSQL sessions and their statements, Redis clients and counters) or
// how one request went (endpoint checks: latency, response body), which is large, has no stable
// meaning across snapshots and is the most likely to hold secrets the
// redaction rules miss.
var dropped = map[string]bool{
	model.ObsContainerLogs:   true,
	model.ObsContainerEvents: true,
	model.ObsHostJournal:     true,
	model.ObsPostgresStatus:  true,
	model.ObsRedisStatus:     true,
	model.ObsEndpointCheck:   true,
}

// New builds a snapshot from an already redacted report, dropping
// time-window observations.
func New(name string, r model.Report) Snapshot {
	kept := make([]model.Observation, 0, len(r.Observations))
	for _, o := range r.Observations {
		if !dropped[o.Kind] {
			kept = append(kept, o)
		}
	}
	r.Observations = kept
	return Snapshot{SnapshotVersion: Version, Name: name, CreatedAt: r.GeneratedAt, Report: r}
}

// DefaultName names a snapshot after its time, e.g. 20261210-140305.
func DefaultName(t time.Time) string { return t.Local().Format("20060102-150405") }

// Dir returns the snapshot directory: $XDG_DATA_HOME/causewalk/snapshots,
// else ~/Library/Application Support/causewalk/snapshots on macOS and
// ~/.local/share/causewalk/snapshots elsewhere.
func Dir(getenv func(string) string, home, goos string) string {
	if x := getenv("XDG_DATA_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "causewalk", "snapshots")
	}
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "causewalk", "snapshots")
	}
	return filepath.Join(home, ".local", "share", "causewalk", "snapshots")
}

// Store keeps snapshots as <dir>/<workspace>/<name>.json.gz, mode 0600.
type Store struct{ Dir string }

// ErrExists is returned by Save when the name is taken and force is false.
var ErrExists = errors.New("snapshot already exists")

// Save writes a snapshot atomically and returns its path.
func (s Store) Save(sn Snapshot, force bool) (string, error) {
	if err := model.ValidateName("snapshot", sn.Name); err != nil {
		return "", err
	}
	dir := filepath.Join(s.Dir, sn.Workspace())
	path := filepath.Join(dir, sn.Name+Ext)
	if _, err := os.Stat(path); err == nil && !force {
		return path, fmt.Errorf("%w: %s/%s (use --force to replace it)", ErrExists, sn.Workspace(), sn.Name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create snapshot directory: %w", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sn); err != nil {
		return "", fmt.Errorf("encode snapshot: %w", err)
	}
	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("compress snapshot: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".snapshot-*")
	if err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	defer os.Remove(tmp.Name()) // gone after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() //nolint:gosec // already failing
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close() //nolint:gosec // already failing
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("write snapshot: %w", err)
	}
	return path, nil
}

// Entry describes a stored snapshot.
type Entry struct {
	Workspace string
	Name      string
	Path      string
	Size      int64
	Snapshot  Snapshot
	// Err is set when the file could not be read; the other fields but
	// Snapshot are still filled.
	Err error
}

// Ref is "workspace/name" or "name".
func (e Entry) Ref() string { return e.Workspace + "/" + e.Name }

// List returns every stored snapshot, oldest first within each workspace.
func (s Store) List() ([]Entry, error) {
	wss, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	var out []Entry
	for _, ws := range wss {
		if !ws.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(s.Dir, ws.Name()))
		if err != nil {
			return nil, fmt.Errorf("list snapshots: %w", err)
		}
		for _, f := range files {
			name, ok := strings.CutSuffix(f.Name(), Ext)
			if !ok || f.IsDir() {
				continue
			}
			e := Entry{Workspace: ws.Name(), Name: name, Path: filepath.Join(s.Dir, ws.Name(), f.Name())}
			if info, err := f.Info(); err == nil {
				e.Size = info.Size()
			}
			e.Snapshot, e.Err = read(e.Path)
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Workspace != out[j].Workspace {
			return out[i].Workspace < out[j].Workspace
		}
		return out[i].Snapshot.CreatedAt.Before(out[j].Snapshot.CreatedAt)
	})
	return out, nil
}

// Find resolves "name" or "workspace/name". A bare name must be unique
// across workspaces.
func (s Store) Find(ref string) (Entry, error) {
	ws, name, qualified := strings.Cut(ref, "/")
	if !qualified {
		name, ws = ws, ""
	}
	if err := model.ValidateName("snapshot", name); err != nil {
		return Entry{}, err
	}
	if ws != "" {
		if err := model.ValidateName("workspace", ws); err != nil {
			return Entry{}, err
		}
		path := filepath.Join(s.Dir, ws, name+Ext)
		info, err := os.Stat(path)
		if err != nil {
			return Entry{}, fmt.Errorf("no snapshot %s (see `causewalk snapshot list`)", ref)
		}
		sn, err := read(path)
		return Entry{Workspace: ws, Name: name, Path: path, Size: info.Size(), Snapshot: sn}, err
	}
	all, err := s.List()
	if err != nil {
		return Entry{}, err
	}
	var found []Entry
	for _, e := range all {
		if e.Name == name {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return Entry{}, fmt.Errorf("no snapshot %s (see `causewalk snapshot list`)", ref)
	case 1:
		return found[0], found[0].Err
	default:
		refs := make([]string, len(found))
		for i, e := range found {
			refs[i] = e.Ref()
		}
		return Entry{}, fmt.Errorf("snapshot %s exists in several workspaces: use one of %s", name, strings.Join(refs, ", "))
	}
}

// Delete removes a snapshot and returns what it removed.
func (s Store) Delete(ref string) (Entry, error) {
	e, err := s.Find(ref)
	if err != nil && e.Path == "" {
		return e, err
	}
	if err := os.Remove(e.Path); err != nil {
		return e, fmt.Errorf("delete snapshot: %w", err)
	}
	return e, nil
}

// maxSnapshotBytes bounds decompression of a snapshot file.
const maxSnapshotBytes = 256 << 20

func read(path string) (Snapshot, error) {
	f, err := os.Open(path) //nolint:gosec // a file in the snapshot directory
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	defer f.Close() // read-only
	zr, err := gzip.NewReader(f)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	var sn Snapshot
	dec := json.NewDecoder(io.LimitReader(zr, maxSnapshotBytes))
	if err := dec.Decode(&sn); err != nil {
		return Snapshot{}, fmt.Errorf("read snapshot %s: %w", path, err)
	}
	if sn.SnapshotVersion != Version {
		return Snapshot{}, fmt.Errorf("snapshot %s has format version %d; this Causewalk reads version %d", path, sn.SnapshotVersion, Version)
	}
	return sn, nil
}
