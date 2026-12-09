package linux

import (
	"reflect"
	"testing"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

func TestParseSmallFiles(t *testing.T) {
	t.Parallel()
	k, a, err := parseUname([]byte("Linux 6.8.0-45-generic x86_64\n"))
	if err != nil || k != "Linux 6.8.0-45-generic" || a != "x86_64" {
		t.Errorf("uname %q %q %v", k, a, err)
	}
	if got := parseOSRelease([]byte("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")); got != "Ubuntu 24.04.1 LTS" {
		t.Errorf("os-release %q", got)
	}
	if got := parseOSRelease([]byte("NAME=Alpine Linux\nVERSION_ID=3.20.3\n")); got != "Alpine Linux 3.20.3" {
		t.Errorf("os-release fallback %q", got)
	}
	if n, err := parseNproc([]byte("8\n")); n != 8 || err != nil {
		t.Errorf("nproc %d %v", n, err)
	}
	if up, err := parseUptime([]byte("1900812.47 7234388.90\n")); up != 1900812 || err != nil {
		t.Errorf("uptime %d %v", up, err)
	}
	l, err := parseLoadavg([]byte("0.52 0.61 0.70 1/123 4567\n"))
	if err != nil || *l != (model.HostLoad{Load1: 0.52, Load5: 0.61, Load15: 0.70}) {
		t.Errorf("loadavg %+v %v", l, err)
	}
	if _, err := parseLoadavg([]byte("")); err == nil {
		t.Error("empty loadavg accepted")
	}
}

func TestParseMeminfo(t *testing.T) {
	t.Parallel()
	m, err := parseMeminfo([]byte(`MemTotal:       32768000 kB
MemFree:          512000 kB
MemAvailable:    1024000 kB
Buffers:          100000 kB
Cached:           400000 kB
SwapTotal:       2097148 kB
SwapFree:              0 kB
`))
	if err != nil {
		t.Fatal(err)
	}
	want := model.HostMemory{TotalBytes: 32768000 * 1024, AvailableBytes: 1024000 * 1024, SwapTotalBytes: 2097148 * 1024}
	if *m != want {
		t.Errorf("got %+v", *m)
	}
	old, _ := parseMeminfo([]byte("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 10 kB\nCached: 40 kB\n"))
	if old.AvailableBytes != 150*1024 {
		t.Errorf("pre-3.14 estimate %d", old.AvailableBytes)
	}
}

func TestParsePressure(t *testing.T) {
	t.Parallel()
	p := parsePressure([]byte(`/proc/pressure/cpu:some avg10=12.50 avg60=8.00 avg300=3.10 total=123
/proc/pressure/cpu:full avg10=0.00 avg60=0.00 avg300=0.00 total=0
/proc/pressure/memory:some avg10=30.00 avg60=25.50 avg300=10.00 total=999
/proc/pressure/memory:full avg10=20.00 avg60=15.25 avg300=5.00 total=500
`))
	if p == nil || p.CPU.SomeAvg60 != 8 || p.Memory.FullAvg60 != 15.25 || p.IO != nil {
		t.Errorf("got %+v %+v %+v", p, p.CPU, p.Memory)
	}
	if parsePressure([]byte("grep: /proc/pressure/cpu: No such file or directory\n")) != nil {
		t.Error("no PSI must be nil")
	}
}

func TestParseDfAndInodes(t *testing.T) {
	t.Parallel()
	fs := parseDf([]byte(`Filesystem     Type     1024-blocks      Used Available Capacity Mounted on
udev           devtmpfs    16340000         0  16340000       0% /dev
tmpfs          tmpfs        3275000      2000   3273000       1% /run
/dev/sda2      ext4       102626232  97000000   325000     100% /
/dev/sdb1      xfs        524032000 100000000 424032000      20% /srv/my data
/dev/loop3     squashfs       65536     65536         0     100% /snap/core20/2318
overlay        overlay    102626232  97000000   325000     100% /var/lib/docker/overlay2/abc/merged
/dev/sda2      ext4       102626232  97000000   325000     100% /
`))
	if len(fs) != 2 || fs[0].Mount != "/" || fs[1].Mount != "/srv/my data" || fs[0].UsePercent != 100 || fs[0].AvailBytes != 325000*1024 {
		t.Fatalf("got %+v", fs)
	}
	mergeInodes(fs, []byte(`Filesystem       Inodes   IUsed    IFree IUse% Mounted on
/dev/sda2       6553600 6553000      600  100% /
/dev/sdb1             -       -        -     - /srv/my data
`))
	if fs[0].InodeUsePct != 100 || fs[0].InodesFree != 600 || fs[1].Inodes != 0 {
		t.Errorf("inodes %+v", fs)
	}
}

func TestParseSS(t *testing.T) {
	t.Parallel()
	got := parseSS([]byte(`LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=601,fd=14))
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))
LISTEN 0      4096            [::]:5432         [::]:*
LISTEN 0      4096               *:9100            *:*    users:(("node_exporter",pid=77,fd=3),("x",pid=78,fd=3))
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=4))
`))
	want := []model.Listener{
		{Address: "127.0.0.53", Port: 53, Process: "systemd-resolve", PID: 601},
		{Address: "0.0.0.0", Port: 22, Process: "sshd", PID: 812},
		{Address: "::", Port: 5432},
		{Address: "0.0.0.0", Port: 9100, Process: "node_exporter", PID: 77},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseUnits(t *testing.T) {
	t.Parallel()
	got := parseUnits([]byte(`nginx.service      loaded failed failed A high performance web server
● backup@db.service loaded failed failed Nightly backup of db
`))
	if len(got) != 2 || got[0].Name != "nginx.service" || got[0].Description != "A high performance web server" ||
		got[1].Name != "backup@db.service" || got[1].Active != "failed" {
		t.Errorf("got %+v", got)
	}
	if u := parseUnits(nil); u == nil || len(u) != 0 {
		t.Error("no failed units must be an empty, non-nil list")
	}
}

func TestParseJournal(t *testing.T) {
	t.Parallel()
	got := parseJournal([]byte(`{"__REALTIME_TIMESTAMP":"1765274400000000","PRIORITY":"3","_SYSTEMD_UNIT":"nginx.service","SYSLOG_IDENTIFIER":"nginx","MESSAGE":"bind() to 0.0.0.0:80 failed (98: Address already in use)"}
{"__REALTIME_TIMESTAMP":"1765274460000000","PRIORITY":"2","SYSLOG_IDENTIFIER":"kernel","MESSAGE":[79,117,116,32,111,102,32,109,101,109,111,114,121,255]}
not json
{"PRIORITY":"3","MESSAGE":"no timestamp"}
`))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Unit != "nginx.service" || got[0].Priority != 3 || !got[0].At.Equal(time.Unix(1765274400, 0)) {
		t.Errorf("entry 0 %+v", got[0])
	}
	if got[1].Message != "Out of memory�" || got[1].Identifier != "kernel" {
		t.Errorf("byte-array message %q", got[1].Message)
	}
}
