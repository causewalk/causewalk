package cli

import (
	"os"
	"os/signal"
	"testing"
	"time"
)

// TestServeAOFStack keeps the Redis-AOF incident running as a fake Docker
// daemon so an MCP client can be pointed at it (Phase 3 exit criterion: an
// agent finds the root cause using only Causewalk tools). It only runs when
// CAUSEWALK_SERVE_AOF names a file; the daemon's DOCKER_HOST is written there.
// It stops on Ctrl-C, when that file is deleted, or after 30 minutes:
//
//	CAUSEWALK_SERVE_AOF=/tmp/aof-host go test ./internal/cli -run TestServeAOFStack -timeout 31m
func TestServeAOFStack(t *testing.T) {
	path := os.Getenv("CAUSEWALK_SERVE_AOF")
	if path == "" {
		t.Skip("set CAUSEWALK_SERVE_AOF to serve the AOF incident")
	}
	d := aofStackAt(t, time.Now())
	if err := os.WriteFile(path, []byte(d.Host()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("serving the AOF incident at %s", d.Host())
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	deadline := time.After(30 * time.Minute)
	for {
		select {
		case <-stop:
			return
		case <-deadline:
			return
		case <-tick.C:
			if _, err := os.Stat(path); err != nil {
				return
			}
		}
	}
}
