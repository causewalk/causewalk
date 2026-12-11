package connection

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestCommandArgv(t *testing.T) {
	t.Parallel()
	argv, err := CommandArgv(CmdJournalErrors, "1800", "500")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); !strings.Contains(got, "--since=-1800s --lines=500") {
		t.Errorf("argv %q", got)
	}
	for _, bad := range [][]string{
		{"1800"},                  // too few
		{"1800", "500", "x"},      // too many
		{"1800; rm -rf /", "500"}, // injection
		{"-1", "500"},
		{"18000000000", "500"},
	} {
		if _, err := CommandArgv(CmdJournalErrors, bad...); err == nil {
			t.Errorf("args %q accepted", bad)
		}
	}
	if _, err := CommandArgv("rm.everything"); err == nil {
		t.Error("unknown command accepted")
	}
	if _, err := CommandArgv(CmdUname, "-a"); err == nil {
		t.Error("argument to an argument-less command accepted")
	}
}

func TestKubeArgv(t *testing.T) {
	t.Parallel()
	argv, err := CommandArgv(CmdKubeGetNamespace, "arn:aws:eks:eu-west-1:123456789012:cluster/prod", "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := "kubectl --context=arn:aws:eks:eu-west-1:123456789012:cluster/prod --request-timeout=20s get " + KubeResources + " --namespace=shop -o json"
	if got := strings.Join(argv, " "); got != want {
		t.Errorf("argv %q\nwant %q", got, want)
	}
	argv, err = CommandArgv(CmdKubeLogsPrevious, "gke_proj_europe-west1_main", "shop", "api-7d4b9c-x2x9z", "api", "200")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); !strings.Contains(got, "--namespace=shop logs api-7d4b9c-x2x9z --container=api --timestamps --previous --tail=200") {
		t.Errorf("argv %q", got)
	}
	for _, bad := range [][]string{
		{"-x", "shop"}, {"prod", "Shop"}, {"prod", "shop;id"}, {"prod", "--all-namespaces"}, {"prod", ""},
	} {
		if _, err := CommandArgv(CmdKubeGetNamespace, bad...); err == nil {
			t.Errorf("args %q accepted", bad)
		}
	}
	for _, bad := range [][]string{
		{"prod", "shop", "-p", "api", "200"}, {"prod", "shop", "api", "--previous", "200"}, {"prod", "shop", "api", "api", "x"},
	} {
		if _, err := CommandArgv(CmdKubeLogsPrevious, bad...); err == nil {
			t.Errorf("args %q accepted", bad)
		}
	}
}

func TestKubeEnvironment(t *testing.T) {
	t.Parallel()
	got := kubeEnvironment([]string{"HOME=/h", "KUBECONFIG=/k", "AWS_PROFILE=prod", "GITHUB_TOKEN=x", "SSH_AUTH_SOCK=/s", "PATHX=1"})
	if strings.Join(got, ",") != "HOME=/h,KUBECONFIG=/k,AWS_PROFILE=prod" {
		t.Errorf("env %v", got)
	}
}

func TestProcNetTCPArgv(t *testing.T) {
	t.Parallel()
	argv, err := CommandArgv(CmdProcNetTCP, "412", "9001")
	if err != nil {
		t.Fatal(err)
	}
	want := `grep -H  /proc/412/cgroup /proc/412/net/tcp /proc/412/net/tcp6 /proc/9001/cgroup /proc/9001/net/tcp /proc/9001/net/tcp6`
	if got := strings.Join(argv, " "); got != want {
		t.Errorf("argv %q\nwant %q", got, want)
	}
	many := make([]string, MaxPIDsPerCommand+1)
	for i := range many {
		many[i] = "1"
	}
	for _, bad := range [][]string{
		nil, many, {"0"}, {"1/../../etc/shadow"}, {"self"}, {"12 13"}, {"-1"}, {"1234567890"},
	} {
		if _, err := CommandArgv(CmdProcNetTCP, bad...); err == nil {
			t.Errorf("args %q accepted", bad)
		}
	}
}

// Every allowlisted program must be a read-only tool. This list is the review
// gate: extending it needs a reason in the PR.
func TestAllowlistOnlyReadOnlyPrograms(t *testing.T) {
	t.Parallel()
	readOnly := map[string]bool{"docker": true, "uname": true, "cat": true, "nproc": true, "grep": true,
		"df": true, "ss": true, "systemctl": true, "journalctl": true, "kubectl": true}
	for id, c := range commands {
		if !readOnly[c.argv[0]] {
			t.Errorf("%s runs %q, which is not on the read-only list", id, c.argv[0])
		}
		if c.argv[0] == "docker" && strings.Join(c.argv, " ") != "docker system dial-stdio" {
			t.Errorf("%s: only `docker system dial-stdio` is allowed", id)
		}
		if c.argv[0] == "systemctl" && c.argv[1] != "list-units" {
			t.Errorf("%s: only `systemctl list-units` is allowed", id)
		}
		if c.argv[0] == "kubectl" {
			verbs := 0
			for _, w := range c.argv[1:] {
				if !strings.HasPrefix(w, "-") {
					verbs++
					if verbs == 1 && w != "get" && w != "logs" {
						t.Errorf("%s: only `kubectl get` and `kubectl logs` are allowed, not %q", id, w)
					}
				}
			}
			if c.argv[1] != "--context={0}" {
				t.Errorf("%s: kubectl must name the context explicitly", id)
			}
		}
	}
}

func TestShellLineQuotes(t *testing.T) {
	t.Parallel()
	if got := shellLine([]string{"echo", "a'b", "$(id)"}); got != `'echo' 'a'\''b' '$(id)'` {
		t.Errorf("got %s", got)
	}
}

func TestLocalRun(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no uname")
	}
	res, err := NewLocal().Run(context.Background(), CmdUname)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Stdout), runtimeKernel()) {
		t.Errorf("uname: %+v", res)
	}
	if _, err := NewLocal().Run(context.Background(), "nope"); err == nil || errors.Is(err, ErrCommandNotFound) {
		t.Errorf("non-allowlisted id: %v", err)
	}
}

func runtimeKernel() string {
	if runtime.GOOS == "darwin" {
		return "Darwin"
	}
	return "Linux"
}

func TestCappedWriter(t *testing.T) {
	t.Parallel()
	w := &cappedWriter{max: 4}
	_, _ = w.Write([]byte("ab"))
	_, _ = w.Write([]byte("cdef"))
	if string(w.buf) != "abcd" || !w.truncated {
		t.Errorf("%q %v", w.buf, w.truncated)
	}
}
