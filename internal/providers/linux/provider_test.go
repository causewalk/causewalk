package linux

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// fakeConn answers allowlisted commands with canned results; anything not in
// the map is "command not found".
type fakeConn struct {
	out map[connection.CommandID]connection.Result
	mu  sync.Mutex
	ran []connection.CommandID
}

func (f *fakeConn) Run(_ context.Context, id connection.CommandID, args ...string) (connection.Result, error) {
	if _, err := connection.CommandArgv(id, args...); err != nil {
		return connection.Result{}, err
	}
	f.mu.Lock()
	f.ran = append(f.ran, id)
	f.mu.Unlock()
	r, ok := f.out[id]
	if !ok {
		return connection.Result{}, connection.ErrCommandNotFound
	}
	return r, nil
}
func (f *fakeConn) DialContext(context.Context, string, string) (net.Conn, error) { return nil, nil }
func (f *fakeConn) Describe() connection.Info                                     { return connection.Info{Type: "fake"} }
func (f *fakeConn) Close() error                                                  { return nil }

func ok(s string) connection.Result { return connection.Result{Stdout: []byte(s)} }

func healthyHost() *fakeConn {
	return &fakeConn{out: map[connection.CommandID]connection.Result{
		connection.CmdUname:       ok("Linux 6.8.0-45-generic x86_64\n"),
		connection.CmdOSRelease:   ok("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"),
		connection.CmdNproc:       ok("8\n"),
		connection.CmdUptime:      ok("1900812.47 7234388.90\n"),
		connection.CmdLoadavg:     ok("0.52 0.61 0.70 1/123 4567\n"),
		connection.CmdMeminfo:     ok("MemTotal: 32768000 kB\nMemAvailable: 16000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"),
		connection.CmdPressure:    ok("/proc/pressure/memory:some avg10=0.00 avg60=0.00 avg300=0.00 total=1\n"),
		connection.CmdDf:          ok("Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 ext4 1000 500 500 50% /\n"),
		connection.CmdDfInodes:    ok("Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda2 100 10 90 10% /\n"),
		connection.CmdSSListen:    ok("LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n"),
		connection.CmdUnitsFailed: ok("backup@db.service loaded failed failed Nightly backup\n"),
		connection.CmdJournalErrors: {
			Stdout: []byte(`{"__REALTIME_TIMESTAMP":"1765274400000000","PRIORITY":"3","_SYSTEMD_UNIT":"backup@db.service","MESSAGE":"pg_dump: error: connection failed"}` + "\n"),
		},
	}}
}

var target = model.Target{Name: "app1", Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: "app1"}}

func run(t *testing.T, c *fakeConn) (bool, []model.Service, []model.Observation, []model.CapabilityGap) {
	t.Helper()
	p := New(func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) })
	ctx := context.Background()
	applies, gaps, err := p.Applies(ctx, target, c)
	if err != nil || !applies {
		return applies, nil, nil, gaps
	}
	svcs, g, err := p.Discover(ctx, target, c)
	if err != nil {
		t.Fatal(err)
	}
	gaps = append(gaps, g...)
	obs, g, err := p.Collect(ctx, target, c, svcs, discovery.CollectOptions{Concurrency: 4, Window: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return true, svcs, obs, append(gaps, g...)
}

func TestHealthyHost(t *testing.T) {
	t.Parallel()
	c := healthyHost()
	applies, svcs, obs, gaps := run(t, c)
	if !applies || len(gaps) != 0 {
		t.Fatalf("applies %v gaps %+v", applies, gaps)
	}
	if len(svcs) != 2 || svcs[0].ID != "app1/host/app1" || svcs[1].ID != "app1/systemd/backup-db.service" || svcs[1].Meta["unit"] != "backup@db.service" {
		t.Fatalf("services %+v", svcs)
	}
	var facts model.HostFacts
	var journal model.HostJournal
	for _, o := range obs {
		switch o.Kind {
		case model.ObsHostFacts:
			_ = o.Decode(&facts)
		case model.ObsHostJournal:
			_ = o.Decode(&journal)
		}
	}
	if facts.OS != "Ubuntu 24.04.1 LTS" || facts.CPUs != 8 || facts.Memory == nil || facts.Load == nil ||
		len(facts.Filesystems) != 1 || facts.Filesystems[0].InodeUsePct != 10 || len(facts.Listeners) != 1 || len(facts.FailedUnits) != 1 {
		t.Errorf("facts %+v", facts)
	}
	if len(journal.Entries) != 1 || journal.Partial || journal.Limit != JournalLimit {
		t.Errorf("journal %+v", journal)
	}
}

func TestNotLinux(t *testing.T) {
	t.Parallel()
	c := &fakeConn{out: map[connection.CommandID]connection.Result{connection.CmdUname: ok("Darwin 24.6.0 arm64\n")}}
	if applies, _, _, gaps := run(t, c); applies || len(gaps) != 0 {
		t.Errorf("macOS must be skipped silently: %v %+v", applies, gaps)
	}
	if len(c.ran) != 1 {
		t.Errorf("only uname may run on a non-Linux target, ran %v", c.ran)
	}
	if applies, _, _, _ := run(t, &fakeConn{}); applies {
		t.Error("no uname: must not apply")
	}
}

func TestDegradedHost(t *testing.T) {
	t.Parallel()
	c := healthyHost()
	// Alpine-like: no systemd, no ss, no PSI; journal readable only in part.
	delete(c.out, connection.CmdUnitsFailed)
	delete(c.out, connection.CmdSSListen)
	delete(c.out, connection.CmdJournalErrors)
	c.out[connection.CmdPressure] = connection.Result{Stderr: []byte("grep: /proc/pressure/cpu: No such file or directory\n"), ExitCode: 2}
	_, svcs, obs, gaps := run(t, c)
	checks := map[string]string{}
	for _, g := range gaps {
		checks[g.Check] = g.Reason
	}
	for _, want := range []string{"systemd", "listeners", "pressure", "journal"} {
		if checks[want] == "" {
			t.Errorf("missing gap %q in %+v", want, gaps)
		}
	}
	if len(svcs) != 1 || len(obs) != 1 {
		t.Errorf("host facts must still be reported: %d services, %d observations", len(svcs), len(obs))
	}
	var facts model.HostFacts
	_ = obs[0].Decode(&facts)
	if facts.FailedUnits != nil || facts.Memory == nil {
		t.Errorf("failed units must be nil (not checked), memory still present: %+v", facts)
	}

	c2 := healthyHost()
	c2.out[connection.CmdJournalErrors] = connection.Result{Stderr: []byte("Hint: You are currently not seeing messages from other users and the system.\n")}
	_, _, obs2, gaps2 := run(t, c2)
	partial := false
	for _, g := range gaps2 {
		partial = partial || (g.Check == "journal" && strings.Contains(g.Reason, "systemd-journal"))
	}
	if !partial || len(obs2) != 2 {
		t.Errorf("partial journal: gaps %+v obs %d", gaps2, len(obs2))
	}
}
