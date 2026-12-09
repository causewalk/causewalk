package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/connection/sshtest"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/providers/linux"
)

// remoteLine is the command line the SSH server receives for an allowlisted command.
func remoteLine(t *testing.T, id connection.CommandID, args ...string) string {
	t.Helper()
	argv, err := connection.CommandArgv(id, args...)
	if err != nil {
		t.Fatal(err)
	}
	q := []string{"'env'", "'LC_ALL=C'"}
	for _, a := range argv {
		q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	return strings.Join(q, " ")
}

func TestLinuxHostOverSSH(t *testing.T) {
	t.Parallel()
	exec := map[string]sshtest.ExecResult{
		remoteLine(t, connection.CmdUname):     {Stdout: "Linux 6.8.0-45-generic x86_64\n"},
		remoteLine(t, connection.CmdOSRelease): {Stdout: "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"},
		remoteLine(t, connection.CmdNproc):     {Stdout: "8\n"},
		remoteLine(t, connection.CmdUptime):    {Stdout: "1900812.47 7234388.90\n"},
		remoteLine(t, connection.CmdLoadavg):   {Stdout: "0.52 0.61 0.70 1/123 4567\n"},
		remoteLine(t, connection.CmdMeminfo):   {Stdout: "MemTotal: 32768000 kB\nMemAvailable: 16000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"},
		remoteLine(t, connection.CmdDf): {Stdout: "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n" +
			"/dev/sda2 ext4 102626232 99000000 3626232 97% /\n"},
		remoteLine(t, connection.CmdDfInodes):    {Stdout: "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda2 6553600 655360 5898240 10% /\n"},
		remoteLine(t, connection.CmdSSListen):    {Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n"},
		remoteLine(t, connection.CmdUnitsFailed): {Stdout: "backup@db.service loaded failed failed Nightly backup\n"},
		remoteLine(t, connection.CmdJournalErrors, "1800", "200"): {
			Stdout: `{"__REALTIME_TIMESTAMP":"1796810100000000","PRIORITY":"3","_SYSTEMD_UNIT":"backup@db.service","MESSAGE":"pg_dump: error: password authentication failed; PGPASSWORD=Sup3rS3cret"}` + "\n",
			Stderr: "Hint: You are currently not seeing messages from other users and the system.\n"},
		// no PSI on this kernel: grep reports the missing files
		remoteLine(t, connection.CmdPressure): {Exit: 2, Stderr: "grep: /proc/pressure/cpu: No such file or directory\n"},
	}
	fx := newSSHFixtureExec(t, true, exec)
	fx.deps.hostProviders = func() []discovery.Provider { return []discovery.Provider{linux.New(fx.deps.now)} }

	var out, errOut bytes.Buffer
	if code := runWith([]string{"scan", "-t", "app", "--color", "never"}, &out, &errOut, fx.deps); code != ExitOK {
		t.Fatalf("scan exit %d\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{
		"✓ Linux host", "Ubuntu 24.04.1 LTS · Linux 6.8.0-45-generic x86_64 · 8 CPUs · up 22d",
		"15.3 GiB available of 31.2 GiB (49%)", "/      ext4  97.9 GiB  3.5 GiB  97%   10%",
		"Failed systemd units: backup@db.service", "Listening: 22 sshd", "1 error entry in the last 30m (backup@db.service ×1) (own entries only)",
		"Discovered 2 containers",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("scan output lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	code := runWith([]string{"diagnose", "-t", "app", "--color", "never", "--min-severity", "info"}, &out, &errOut, fx.deps)
	if code != ExitOK && code != ExitFindings {
		t.Fatalf("diagnose exit %d\n%s%s", code, out.String(), errOut.String())
	}
	o := out.String()
	for _, want := range []string{"Filesystem almost full: /", "systemd unit failed: backup@db.service", "pg_dump: error",
		"[logs 5m ago]", "systemd-journal", "/proc/pressure"} {
		if !strings.Contains(o, want) {
			t.Errorf("diagnose output lacks %q:\n%s", want, o)
		}
	}
	if strings.Contains(o+errOut.String(), "Sup3rS3cret") {
		t.Error("journal secret leaked")
	}
}
