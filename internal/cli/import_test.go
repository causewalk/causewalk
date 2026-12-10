package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stackdoctor/stackdoctor/internal/config"
	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// contextsFS holds a docker config with the given contexts (name → endpoint).
func contextsFS(current string, contexts map[string]string) fstest.MapFS {
	fs := fstest.MapFS{"home/u/.docker/config.json": {Data: []byte(`{"currentContext":"` + current + `"}`)}}
	for name, host := range contexts {
		sum := sha256.Sum256([]byte(name))
		fs["home/u/.docker/contexts/meta/"+hex.EncodeToString(sum[:])+"/meta.json"] = &fstest.MapFile{
			Data: []byte(`{"Name":"` + name + `","Metadata":{},"Endpoints":{"docker":{"Host":"` + host + `"}}}`),
		}
	}
	return fs
}

func contextDeps(t *testing.T, current string, contexts map[string]string) (deps, string) {
	t.Helper()
	d := testDeps("")
	files := contextsFS(current, contexts)
	d.dockerE = func() (connection.DockerEnv, error) {
		return connection.DockerEnv{Getenv: func(string) string { return "" }, Home: "/home/u", FS: files}, nil
	}
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	d.configPath = func() (string, error) { return cfg, nil }
	return d, cfg
}

func TestImportDockerContexts(t *testing.T) {
	t.Parallel()
	d, cfg := contextDeps(t, "colima", map[string]string{
		"colima":       "unix:///home/u/.colima/default/docker.sock",
		"prod":         "ssh://deploy@prod.example:2222",
		"stage":        "ssh://stage.example",
		"remote-tls":   "tcp://10.0.0.9:2376",
		"local":        "unix:///tmp/other.sock",
		"team+feature": "unix:///tmp/feature.sock",
	})
	f := config.File{Targets: []model.Target{
		{Name: "prod", Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: "ssh://deploy@prod.example:2222"}},
		{Name: "stage", Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: "ops@stage.example"}},
	}}
	if err := f.Save(cfg); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cfg)

	var out, errOut bytes.Buffer
	if code := runWith([]string{"target", "import", "docker-contexts", "--dry-run"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("dry run exit %d: %s%s", code, out.String(), errOut.String())
	}
	if after, _ := os.ReadFile(cfg); !bytes.Equal(before, after) {
		t.Error("--dry-run must not change the config")
	}
	if !strings.Contains(out.String(), "Dry run: 2 targets would be added") {
		t.Errorf("dry run output:\n%s", out.String())
	}

	out.Reset()
	if code := runWith([]string{"target", "import", "docker-contexts"}, &out, &errOut, d); code != ExitOK {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	o := out.String()
	for _, want := range []string{
		"colima *", "docker-context  unix:///home/u/.colima/default/docker.sock  added",
		"prod", "already saved",
		"stage", "skipped: a different target stage exists",
		"remote-tls", "skipped: tcp:// endpoints are not supported yet",
		`skipped: "local" is reserved for this machine`,
		"team-feature", "* current context", "Added 2 targets to " + cfg,
	} {
		if !strings.Contains(o, want) {
			t.Errorf("output lacks %q:\n%s", want, o)
		}
	}
	saved, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.ConnectionSpec{}
	for _, tg := range saved.Targets {
		got[tg.Name] = tg.Connection
	}
	if len(got) != 4 || got["colima"] != (model.ConnectionSpec{Type: model.ConnDockerContext, Context: "colima"}) ||
		got["team-feature"] != (model.ConnectionSpec{Type: model.ConnDockerContext, Context: "team+feature"}) ||
		got["stage"].Host != "ops@stage.example" {
		t.Errorf("saved targets = %+v", got)
	}

	// Running it again adds nothing.
	out.Reset()
	if code := runWith([]string{"target", "import", "docker-contexts"}, &out, &errOut, d); code != ExitOK || !strings.Contains(out.String(), "Nothing to add") {
		t.Errorf("second import: exit %d\n%s", code, out.String())
	}
}

func TestImportNoDockerContexts(t *testing.T) {
	t.Parallel()
	d, cfg := contextDeps(t, "", nil)
	var out, errOut bytes.Buffer
	if code := runWith([]string{"target", "import", "docker-contexts"}, &out, &errOut, d); code != ExitOK ||
		!strings.Contains(out.String(), `No Docker contexts found besides "default"`) {
		t.Errorf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Error("no config file must be written")
	}
}

// A docker-context target whose context points at ssh:// is scanned over
// StackDoctor's own SSH, whether it comes from -t, --env or a saved target.
func TestSSHContextTargetsBecomeSSH(t *testing.T) {
	t.Parallel()
	d, cfg := contextDeps(t, "", map[string]string{
		"remote": "ssh://deploy@remote.example",
		"colima": "unix:///home/u/.colima/default/docker.sock",
	})
	f := config.File{Targets: []model.Target{
		{Name: "far", Connection: model.ConnectionSpec{Type: model.ConnDockerContext, Context: "remote"}},
		{Name: "near", Connection: model.ConnectionSpec{Type: model.ConnDockerContext, Context: "colima"}},
	}}
	if err := f.Save(cfg); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(t.TempDir(), "stackdoctor.yaml")
	if err := os.WriteFile(ws, []byte("workspace: shop\nenvironments:\n  prod:\n    targets:\n      - {name: edge, context: remote}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, _, err := d.resolveTargets(&collectFlags{targets: []string{"far", "near"}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "far" || got[0].Connection != (model.ConnectionSpec{Type: model.ConnSSH, Host: "ssh://deploy@remote.example"}) {
		t.Errorf("saved ssh context: %+v", got[0])
	}
	if got[1].Connection.Type != model.ConnDockerContext {
		t.Errorf("unix context must stay a docker-context target: %+v", got[1])
	}
	got, _, err = d.resolveTargets(&collectFlags{env: "prod", configFile: ws})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "edge" || got[0].Connection.Type != model.ConnSSH || got[0].Environment != "prod" {
		t.Errorf("workspace ssh context: %+v", got[0])
	}

	got, _, err = d.resolveTargets(&collectFlags{contextArg: "remote"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Name != "remote" || got[0].Connection.Type != model.ConnSSH {
		t.Errorf("--context remote: %+v", got[0])
	}
}
