package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestStyleFor(t *testing.T) {
	t.Parallel()
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	file, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	tests := []struct {
		name string
		mode string
		env  func(string) string
		w    any
		want bool
	}{
		{"auto, buffer", colorAuto, env(), &bytes.Buffer{}, false},
		{"auto, regular file", colorAuto, env(), file, false},
		{"auto, forced", colorAuto, env("FORCE_COLOR", "1"), &bytes.Buffer{}, true},
		{"auto, CLICOLOR_FORCE", colorAuto, env("CLICOLOR_FORCE", "1"), &bytes.Buffer{}, true},
		{"NO_COLOR beats FORCE_COLOR", colorAuto, env("NO_COLOR", "1", "FORCE_COLOR", "1"), &bytes.Buffer{}, false},
		{"dumb terminal", colorAuto, env("TERM", "dumb", "FORCE_COLOR", "1"), &bytes.Buffer{}, false},
		{"always", colorAlways, env("NO_COLOR", "1"), &bytes.Buffer{}, true},
		{"never", colorNever, env("FORCE_COLOR", "1"), &bytes.Buffer{}, false},
	}
	for _, tt := range tests {
		w := tt.w.(interface{ Write([]byte) (int, error) })
		st, err := styleFor(tt.mode, w, tt.env)
		if err != nil || st.Color != tt.want {
			t.Errorf("%s: colour=%v err=%v, want %v", tt.name, st.Color, err, tt.want)
		}
	}
	if _, err := styleFor("rainbow", &bytes.Buffer{}, env()); err == nil {
		t.Error("invalid mode must fail")
	}
}

func TestColorFlag(t *testing.T) {
	t.Parallel()
	d := aofStack(t)
	var out, errOut bytes.Buffer
	runWith([]string{"diagnose", "--color", "always"}, &out, &errOut, testDeps(d.Host()))
	if !bytes.Contains(out.Bytes(), []byte("\x1b[1m\x1b[31mCRITICAL\x1b[0m")) {
		t.Errorf("--color always must colour the severity:\n%q", out.String())
	}
	out.Reset()
	runWith([]string{"diagnose", "-o", "json", "--color", "always"}, &out, &errOut, testDeps(d.Host()))
	if bytes.Contains(out.Bytes(), []byte("\x1b[")) {
		t.Error("JSON output must never contain colour codes")
	}
	if code := runWith([]string{"scan", "--color", "rainbow"}, &out, &errOut, testDeps(d.Host())); code != ExitUsage {
		t.Errorf("bad --color: exit %d", code)
	}
}
