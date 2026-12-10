// Package version exposes build information injected at link time.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set with -ldflags "-X github.com/causewalk/causewalk/internal/version.Version=...".
// Release builds (make build, GoReleaser) set all three; `go install` sets none,
// so Info falls back to the module and VCS data Go embeds in every binary.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Build is the effective build information.
type Build struct {
	Version string
	Commit  string
	Date    string
}

// Info returns the link-time values, completed from debug.ReadBuildInfo when
// they were not set.
func Info() Build {
	bi, _ := debug.ReadBuildInfo()
	return resolve(Build{Version: Version, Commit: Commit, Date: Date}, bi)
}

func resolve(b Build, bi *debug.BuildInfo) Build {
	if bi == nil {
		return b
	}
	if b.Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		// `go install …@v1.2.3` records the module version.
		b.Version = bi.Main.Version
	}
	var modified, fromVCS bool
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if b.Commit == "none" && s.Value != "" {
				b.Commit, fromVCS = s.Value, true
				if len(b.Commit) > 7 {
					b.Commit = b.Commit[:7]
				}
			}
		case "vcs.time":
			if b.Date == "unknown" && s.Value != "" {
				b.Date = s.Value
			}
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if modified && fromVCS {
		b.Commit += "-dirty"
	}
	return b
}

// String returns a single-line human readable version description.
func String() string {
	b := Info()
	return fmt.Sprintf("causewalk %s (commit %s, built %s, %s %s/%s)",
		b.Version, b.Commit, b.Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
