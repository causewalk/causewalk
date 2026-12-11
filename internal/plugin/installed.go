package plugin

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/connection"
)

// Status is whether a plugin may run.
type Status string

// Plugin statuses.
const (
	// StatusTrusted: trusted and unchanged; it runs.
	StatusTrusted Status = "trusted"
	// StatusUntrusted: never trusted; it does not run.
	StatusUntrusted Status = "untrusted"
	// StatusChanged: a file differs from what was trusted; it does not run.
	StatusChanged Status = "changed"
	// StatusInvalid: the manifest or the files are not usable.
	StatusInvalid Status = "invalid"
)

// Installed is a plugin directory and what Causewalk found in it.
type Installed struct {
	// Name is the directory name; a valid manifest has the same name.
	Name     string
	Dir      string
	Manifest Manifest
	// Digests are the current SHA-256 of the manifest and the executable;
	// empty when the files could not be read.
	Digests map[string]string
	Status  Status
	// Reason explains a status other than trusted, with what to do.
	Reason string
}

// Scan lists the plugins installed in dir and checks each against the
// trusted records. A missing directory means no plugins.
func Scan(dir string, trusted map[string]config.TrustedPlugin) ([]Installed, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read plugin directory: %w", err)
	}
	var out []Installed
	for _, e := range entries {
		if !e.IsDir() || e.Name()[0] == '.' {
			continue
		}
		out = append(out, inspect(filepath.Join(dir, e.Name()), trusted))
	}
	return out, nil
}

// Find returns the installed plugin with the given name.
func Find(dir, name string, trusted map[string]config.TrustedPlugin) (Installed, error) {
	path := filepath.Join(dir, name)
	if !namePattern.MatchString(name) {
		return Installed{}, fmt.Errorf("%q is not a plugin name", name)
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		return Installed{}, fmt.Errorf("no plugin %s in %s (a plugin is a directory with %s and its executable)", name, dir, ManifestFile)
	}
	return inspect(path, trusted), nil
}

func inspect(dir string, trusted map[string]config.TrustedPlugin) Installed {
	in := Installed{Name: filepath.Base(dir), Dir: dir, Status: StatusInvalid}
	if err := connection.CheckPluginPerms(dir); err != nil {
		in.Reason = err.Error()
		return in
	}
	mpath := filepath.Join(dir, ManifestFile)
	if err := connection.CheckPluginPerms(mpath); err != nil {
		in.Reason = err.Error()
		return in
	}
	b, err := os.ReadFile(mpath) //nolint:gosec // a plugin manifest the user installed
	if err != nil {
		in.Reason = fmt.Sprintf("read %s: %v", ManifestFile, err)
		return in
	}
	m, err := ParseManifest(b)
	if err != nil {
		in.Reason = fmt.Sprintf("%s: %v", ManifestFile, err)
		return in
	}
	in.Manifest = m
	if m.Name != in.Name {
		in.Reason = fmt.Sprintf("%s names the plugin %q but the directory is %q", ManifestFile, m.Name, in.Name)
		return in
	}
	epath := filepath.Join(dir, m.Executable)
	if err := connection.CheckPluginPerms(epath); err != nil {
		in.Reason = err.Error()
		return in
	}
	fi, err := os.Stat(epath)
	if err != nil {
		in.Reason = fmt.Sprintf("executable %s: %v", m.Executable, err)
		return in
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o100 == 0 {
		in.Reason = fmt.Sprintf("%s is not an executable file (chmod u+x)", m.Executable)
		return in
	}
	in.Digests = map[string]string{}
	for _, f := range []string{ManifestFile, m.Executable} {
		d, err := connection.FileSHA256(filepath.Join(dir, f))
		if err != nil {
			in.Reason = fmt.Sprintf("read %s: %v", f, err)
			in.Digests = nil
			return in
		}
		in.Digests[f] = d
	}

	t, ok := trusted[in.Name]
	switch {
	case !ok:
		in.Status = StatusUntrusted
		in.Reason = fmt.Sprintf("not trusted; review it and run `causewalk plugin trust %s`", in.Name)
	case !maps.Equal(t.Digests, in.Digests):
		in.Status = StatusChanged
		in.Reason = fmt.Sprintf("files changed since it was trusted on %s; review them and run `causewalk plugin trust %s` again",
			t.TrustedAt.Format(time.DateOnly), in.Name)
	default:
		in.Status = StatusTrusted
	}
	return in
}

// Trust returns the record that trusts the plugin as it is now.
func (in Installed) Trust(now time.Time) (config.TrustedPlugin, error) {
	if in.Status == StatusInvalid {
		return config.TrustedPlugin{}, fmt.Errorf("plugin %s cannot be trusted: %s", in.Name, in.Reason)
	}
	return config.TrustedPlugin{Version: in.Manifest.Version, Digests: in.Digests, TrustedAt: now.UTC()}, nil
}
