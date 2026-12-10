package docker

import (
	"testing"
)

func TestJVMSettings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		env, argv []string
		heap      int64
		pct       float64
		source    string
	}{
		{"JAVA_OPTS", []string{"JAVA_OPTS=-Xms512m -Xmx2g -XX:+UseG1GC"}, nil, 2 << 30, 0, "env JAVA_OPTS"},
		{"tool options win over others", []string{"APP_OPTS=-Xmx1g", "JAVA_TOOL_OPTIONS=-Xmx768m"}, nil, 768 << 20, 0, "env JAVA_TOOL_OPTIONS"},
		{"any variable", []string{"CATALINA_OPTS=-Xmx4G"}, nil, 4 << 30, 0, "env CATALINA_OPTS"},
		{"percentage", []string{"JAVA_OPTS=-XX:MaxRAMPercentage=75.0"}, nil, 0, 75, "env JAVA_OPTS"},
		{"command", nil, []string{"java", "-Xmx512m", "-jar", "app.jar"}, 512 << 20, 0, "command"},
		{"plain bytes", nil, []string{"java", "-Xmx1048576"}, 1 << 20, 0, "command"},
		{"not a flag", []string{"NOTE=use -Xmx2gb wisely"}, nil, 0, 0, ""},
		{"none", []string{"PATH=/usr/bin"}, []string{"redis-server"}, 0, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			j := jvmSettings(tt.env, tt.argv)
			if tt.source == "" {
				if j != nil {
					t.Errorf("want none, got %+v", j)
				}
				return
			}
			if j == nil || j.MaxHeapBytes != tt.heap || j.MaxRAMPercentage != tt.pct || j.Source != tt.source {
				t.Errorf("got %+v, want heap %d pct %v source %q", j, tt.heap, tt.pct, tt.source)
			}
		})
	}
}

func TestConfigOf(t *testing.T) {
	t.Parallel()
	var c ContainerJSON
	c.Image = "sha256:abc"
	c.Config.Image = "app:1.5"
	c.Config.Env = []string{"A=1", "B=x=y", "=junk"}
	c.HostConfig.CPUQuota = 150000
	pids := int64(200)
	c.HostConfig.PidsLimit = &pids
	c.Config.Healthcheck = &HealthConfig{Test: []string{"CMD", "true"}, Interval: 30e9, Retries: 3}
	c.Mounts = []MountPoint{
		{Type: "volume", Name: "pgdata", Source: "/var/lib/docker/volumes/pgdata/_data", Destination: "/var/lib/postgresql/data", RW: true},
		{Type: "bind", Source: "/srv/conf", Destination: "/etc/app", RW: false},
	}
	cfg := configOf(c)
	if cfg.ImageID != "sha256:abc" || cfg.Image != "app:1.5" || cfg.CPULimit != 1.5 || cfg.PidsLimit != 200 {
		t.Errorf("config %+v", cfg)
	}
	if cfg.Env["B"] != "x=y" || len(cfg.Env) != 2 {
		t.Errorf("env %v", cfg.Env)
	}
	if len(cfg.Mounts) != 2 || cfg.Mounts[0].Destination != "/etc/app" || !cfg.Mounts[0].ReadOnly || cfg.Mounts[1].Source != "pgdata" {
		t.Errorf("mounts %+v", cfg.Mounts)
	}
	if h := cfg.Healthcheck; h == nil || h.IntervalSeconds != 30 || h.Retries != 3 {
		t.Errorf("healthcheck %+v", h)
	}
}
