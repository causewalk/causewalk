package docker

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestHexAddr(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"060012AC:18EB":                         "172.18.0.6:6379",
		"00000000:1F90":                         "0.0.0.0:8080",
		"0100007F:0050":                         "127.0.0.1:80",
		"0000000000000000FFFF0000030012AC:1538": "172.18.0.3:5432", // IPv4-mapped
		"00000000000000000000000001000000:0016": "[::1]:22",
	} {
		if got, ok := hexAddr(in); !ok || got != want {
			t.Errorf("hexAddr(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "nothex:0050", "0100007F", "0100007F:XYZ", "01:0050"} {
		if _, ok := hexAddr(bad); ok {
			t.Errorf("hexAddr(%q) accepted", bad)
		}
	}
}

// procLines are real-format lines of /proc/<pid>/net/tcp for a backend
// (172.18.0.6) listening on 8080 with a connection to redis:6379 and one
// accepted from nginx.
var procLines = []string{
	"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
	"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31871 1 0000000000000000 100 0 0 10 0",
	"   1: 060012AC:A1B2 030012AC:18EB 01 00000000:00000000 02:000AF4D8 00000000     0        0 31890 2 0000000000000000 20 4 30 10 -1",
	"   2: 060012AC:1F90 070012AC:C350 01 00000000:00000000 00:00000000 00000000     0        0 31899 1 0000000000000000 20 4 30 10 -1",
	"   3: 060012AC:A1B4 030012AC:18EB 06 00000000:00000000 03:00000F9A 00000000     0        0 0 3 0000000000000000",
}

func TestParseProcNetTCP(t *testing.T) {
	t.Parallel()
	got := parseProcNetTCP(procLines)
	want := model.ContainerConnections{
		Listening: []uint16{8080},
		Established: []model.TCPConnection{
			{Local: "172.18.0.6:41394", Remote: "172.18.0.3:6379"},
			{Local: "172.18.0.6:8080", Remote: "172.18.0.7:50000"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

type fakeExec struct {
	args   []string
	result connection.Result
	err    error
}

func (f *fakeExec) Run(_ context.Context, id connection.CommandID, args ...string) (connection.Result, error) {
	if id != connection.CmdProcNetTCP {
		return connection.Result{}, connection.ErrCommandNotFound
	}
	f.args = append(f.args, args...)
	return f.result, f.err
}

func grepOutput(pid, fullID string, tcp []string) string {
	var b strings.Builder
	b.WriteString("/proc/" + pid + "/cgroup:0::/system.slice/docker-" + fullID + ".scope\n")
	for _, l := range tcp {
		b.WriteString("/proc/" + pid + "/net/tcp:" + l + "\n")
	}
	return b.String()
}

func TestConnections(t *testing.T) {
	t.Parallel()
	backendID := strings.Repeat("b", 64)
	refs := []pidRef{{svc: "local/container/backend", fullID: backendID, pid: 412}}

	t.Run("reads tables of PIDs that belong to the container", func(t *testing.T) {
		t.Parallel()
		ex := &fakeExec{result: connection.Result{Stdout: []byte(grepOutput("412", backendID, procLines))}}
		got, gaps := connections(context.Background(), ex, "local", refs)
		if len(gaps) != 0 || len(got["local/container/backend"].Established) != 2 {
			t.Fatalf("got %+v, gaps %+v", got, gaps)
		}
		if !reflect.DeepEqual(ex.args, []string{"412"}) {
			t.Errorf("args %v", ex.args)
		}
	})
	t.Run("PID of another machine is not trusted", func(t *testing.T) {
		t.Parallel()
		other := strings.Repeat("c", 64)
		ex := &fakeExec{result: connection.Result{Stdout: []byte(grepOutput("412", other, procLines))}}
		got, gaps := connections(context.Background(), ex, "local", refs)
		if len(got) != 0 || len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "do not belong") {
			t.Fatalf("got %+v, gaps %+v", got, gaps)
		}
	})
	t.Run("no /proc (Docker Desktop)", func(t *testing.T) {
		t.Parallel()
		ex := &fakeExec{result: connection.Result{ExitCode: 2, Stderr: []byte("grep: /proc/412/cgroup: No such file or directory\n")}}
		_, gaps := connections(context.Background(), ex, "local", refs)
		if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "VM") {
			t.Fatalf("gaps %+v", gaps)
		}
	})
	t.Run("permission denied", func(t *testing.T) {
		t.Parallel()
		ex := &fakeExec{result: connection.Result{ExitCode: 2, Stdout: []byte("/proc/412/cgroup:0::/docker-" + backendID + "\n"),
			Stderr: []byte("grep: /proc/412/net/tcp: Permission denied\n")}}
		_, gaps := connections(context.Background(), ex, "local", refs)
		if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "permission") {
			t.Fatalf("gaps %+v", gaps)
		}
	})
	t.Run("batches PIDs", func(t *testing.T) {
		t.Parallel()
		many := make([]pidRef, connection.MaxPIDsPerCommand+3)
		for i := range many {
			many[i] = pidRef{svc: "s", fullID: backendID, pid: i + 1}
		}
		ex := &fakeExec{}
		_, _ = connections(context.Background(), ex, "local", many)
		if len(ex.args) != len(many) {
			t.Errorf("%d PIDs sent, want %d", len(ex.args), len(many))
		}
	})
}

func TestNetworkOfKeepsNoEnvValues(t *testing.T) {
	t.Parallel()
	var c ContainerJSON
	c.HostConfig.NetworkMode = "kfks_default"
	c.Config.Env = []string{"DATABASE_URL=postgres://app:S3cret@db:5432/app", "API_TOKEN=abc", "REDIS_HOST=cache"}
	c.Config.ExposedPorts = map[string]struct{}{"8080/tcp": {}, "53/udp": {}}
	c.NetworkSettings.Networks = map[string]EndpointSettings{"kfks_default": {
		IPAddress: "172.18.0.6", Gateway: "172.18.0.1", Aliases: []string{"backend", "4f2a9c1b3d5e"}, DNSNames: []string{"kfks-backend-1", "backend"},
	}}
	n := networkOf(c, nil)
	if !reflect.DeepEqual(n.ExposedPorts, []uint16{8080}) {
		t.Errorf("exposed %v", n.ExposedPorts)
	}
	if got := n.Networks[0].Aliases; !reflect.DeepEqual(got, []string{"backend", "kfks-backend-1"}) {
		t.Errorf("aliases %v (container IDs must be dropped)", got)
	}
	want := []model.HostReference{
		{Kind: "env", Where: "DATABASE_URL", Scheme: "postgres", Host: "db", Port: 5432},
		{Kind: "env", Where: "REDIS_HOST", Host: "cache"},
	}
	if !reflect.DeepEqual(n.References, want) {
		t.Errorf("refs %+v", n.References)
	}
}
