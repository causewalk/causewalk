package version

import (
	"runtime/debug"
	"testing"
)

func TestResolve(t *testing.T) {
	t.Parallel()
	unset := Build{Version: "dev", Commit: "none", Date: "unknown"}
	vcs := []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef"},
		{Key: "vcs.time", Value: "2026-12-10T10:00:00Z"},
	}
	tests := []struct {
		name string
		in   Build
		bi   *debug.BuildInfo
		want Build
	}{
		{"no build info", unset, nil, unset},
		{
			"go install at a tag",
			unset,
			&debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}, Settings: vcs},
			Build{Version: "v0.3.0", Commit: "0123456", Date: "2026-12-10T10:00:00Z"},
		},
		{
			"local go build, dirty tree",
			unset,
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: append(vcs, debug.BuildSetting{Key: "vcs.modified", Value: "true"})},
			Build{Version: "dev", Commit: "0123456-dirty", Date: "2026-12-10T10:00:00Z"},
		},
		{
			"ldflags win",
			Build{Version: "v0.3.0", Commit: "abc1234", Date: "2026-12-01T00:00:00Z"},
			&debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}, Settings: append(vcs, debug.BuildSetting{Key: "vcs.modified", Value: "true"})},
			Build{Version: "v0.3.0", Commit: "abc1234", Date: "2026-12-01T00:00:00Z"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := resolve(tt.in, tt.bi); got != tt.want {
				t.Errorf("resolve() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
