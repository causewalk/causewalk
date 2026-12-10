package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"testing/fstest"
)

func contextMeta(name, host string) (string, *fstest.MapFile) {
	sum := sha256.Sum256([]byte(name))
	return "home/u/.docker/contexts/meta/" + hex.EncodeToString(sum[:]) + "/meta.json",
		&fstest.MapFile{Data: []byte(`{"Name":"` + name + `","Endpoints":{"docker":{"Host":"` + host + `","SkipTLSVerify":false}}}`)}
}

func TestResolveDockerEndpoint(t *testing.T) {
	t.Parallel()
	desktopPath, desktopMeta := contextMeta("desktop-linux", "unix:///home/u/.docker/run/docker.sock")
	colimaPath, colimaMeta := contextMeta("colima", "unix:///home/u/.colima/default/docker.sock")

	tests := []struct {
		name     string
		env      map[string]string
		files    fstest.MapFS
		override string
		want     DockerEndpoint
		wantErr  bool
	}{
		{
			name: "DOCKER_HOST wins",
			env:  map[string]string{"DOCKER_HOST": "unix:///tmp/d.sock", "DOCKER_CONTEXT": "colima"},
			want: DockerEndpoint{Host: "unix:///tmp/d.sock", Source: "DOCKER_HOST"},
		},
		{
			name:     "--context beats DOCKER_HOST",
			env:      map[string]string{"DOCKER_HOST": "unix:///tmp/d.sock"},
			files:    fstest.MapFS{colimaPath: colimaMeta},
			override: "colima",
			want:     DockerEndpoint{Context: "colima", Host: "unix:///home/u/.colima/default/docker.sock", Source: "--context flag"},
		},
		{
			name:  "DOCKER_CONTEXT",
			env:   map[string]string{"DOCKER_CONTEXT": "colima"},
			files: fstest.MapFS{colimaPath: colimaMeta},
			want:  DockerEndpoint{Context: "colima", Host: "unix:///home/u/.colima/default/docker.sock", Source: "DOCKER_CONTEXT"},
		},
		{
			name: "currentContext from config (Docker Desktop)",
			files: fstest.MapFS{
				"home/u/.docker/config.json": {Data: []byte(`{"auths":{},"currentContext":"desktop-linux"}`)},
				desktopPath:                  desktopMeta,
			},
			want: DockerEndpoint{Context: "desktop-linux", Host: "unix:///home/u/.docker/run/docker.sock", Source: "docker config currentContext"},
		},
		{
			name: "DOCKER_CONFIG relocates config dir",
			env:  map[string]string{"DOCKER_CONFIG": "/etc/dockercfg"},
			files: fstest.MapFS{
				"etc/dockercfg/config.json": {Data: []byte(`{"currentContext":"default"}`)},
				"var/run/docker.sock":       {},
			},
			want: DockerEndpoint{Context: "default", Host: "unix:///var/run/docker.sock", Source: "default socket"},
		},
		{
			name:  "default context falls back to OrbStack socket",
			files: fstest.MapFS{"home/u/.orbstack/run/docker.sock": {}},
			want:  DockerEndpoint{Context: "default", Host: "unix:///home/u/.orbstack/run/docker.sock", Source: "OrbStack socket"},
		},
		{
			name: "nothing found returns default socket",
			want: DockerEndpoint{Context: "default", Host: "unix:///var/run/docker.sock", Source: "default socket (not found)"},
		},
		{
			name:    "unknown context",
			env:     map[string]string{"DOCKER_CONTEXT": "nope"},
			wantErr: true,
		},
		{
			name:    "corrupt config",
			files:   fstest.MapFS{"home/u/.docker/config.json": {Data: []byte(`{`)}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := tt.files
			if files == nil {
				files = fstest.MapFS{}
			}
			env := DockerEnv{
				Getenv: func(k string) string { return tt.env[k] },
				Home:   "/home/u",
				FS:     files,
			}
			got, err := ResolveDockerEndpoint(env, tt.override)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestDockerEndpointNetwork(t *testing.T) {
	t.Parallel()
	n, a, err := DockerEndpoint{Host: "unix:///var/run/docker.sock"}.Network()
	if err != nil || n != "unix" || a != "/var/run/docker.sock" {
		t.Fatalf("got %q %q %v", n, a, err)
	}
	for _, h := range []string{"ssh://user@host", "tcp://1.2.3.4:2376", "npipe:////./pipe/docker_engine", "weird://x"} {
		if _, _, err := (DockerEndpoint{Host: h}).Network(); err == nil {
			t.Errorf("%s should be unsupported for now", h)
		}
	}
}

func TestListDockerContexts(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"home/u/.docker/config.json":                 {Data: []byte(`{"currentContext":"colima"}`)},
		"home/u/.docker/contexts/meta/bad/meta.json": {Data: []byte(`{not json`)},
		"home/u/.docker/contexts/meta/empty/x":       {}, // a directory without meta.json is ignored
	}
	for name, host := range map[string]string{
		"colima": "unix:///home/u/.colima/default/docker.sock",
		"prod":   "ssh://deploy@prod.example:2222",
	} {
		p, m := contextMeta(name, host)
		files[p] = m
	}
	env := DockerEnv{Getenv: func(string) string { return "" }, Home: "/home/u", FS: files}
	got, current, errs := ListDockerContexts(env)
	if current != "colima" {
		t.Errorf("current = %q", current)
	}
	if len(got) != 2 || got[0].Name != "colima" || got[1].Name != "prod" || got[1].Host != "ssh://deploy@prod.example:2222" {
		t.Errorf("contexts = %+v", got)
	}
	if len(errs) != 1 {
		t.Errorf("errs = %v, want one for the invalid meta.json", errs)
	}

	none, current, errs := ListDockerContexts(DockerEnv{Getenv: func(string) string { return "" }, Home: "/home/u", FS: fstest.MapFS{}})
	if len(none) != 0 || current != "" || len(errs) != 0 {
		t.Errorf("no docker config: %v %q %v", none, current, errs)
	}
}
