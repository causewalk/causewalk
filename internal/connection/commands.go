package connection

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// CommandID names an allowlisted command. Commands are fixed argv, never a
// shell string; adding one needs review (AGENTS.md §2.2). Every command here
// must be read-only on the target.
type CommandID string

// Allowlisted commands.
const (
	// CmdDockerDialStdio proxies stdin/stdout to the Docker daemon socket on
	// the target. It is how the Docker CLI itself reaches ssh:// hosts. It is
	// read-only on its own: it only carries the HTTP requests Causewalk's
	// GET-only Docker client sends. Used when the SSH server refuses socket
	// forwarding (AllowStreamLocalForwarding no).
	CmdDockerDialStdio CommandID = "docker.dial-stdio"

	// Linux host facts (provider linux). All read files under /proc or /etc,
	// or query state; none takes a free-form argument.
	CmdUname       CommandID = "linux.uname"        // kernel name, release, machine
	CmdOSRelease   CommandID = "linux.os-release"   // distribution name
	CmdNproc       CommandID = "linux.nproc"        // online CPUs
	CmdUptime      CommandID = "linux.uptime"       // /proc/uptime
	CmdLoadavg     CommandID = "linux.loadavg"      // /proc/loadavg
	CmdMeminfo     CommandID = "linux.meminfo"      // /proc/meminfo
	CmdPressure    CommandID = "linux.pressure"     // PSI, kernel ≥ 4.20
	CmdDf          CommandID = "linux.df"           // disk usage with fs type
	CmdDfInodes    CommandID = "linux.df-inodes"    // inode usage
	CmdSSListen    CommandID = "linux.ss-listen"    // listening TCP sockets
	CmdUnitsFailed CommandID = "linux.units-failed" // failed systemd units
	// CmdJournalErrors reads error-level journal entries. Args: window in
	// seconds, max entries; both validated as small integers.
	CmdJournalErrors CommandID = "linux.journal-errors"

	// CmdProcNetTCP reads, for each container init PID given, its cgroup (to
	// prove the PID belongs to that container) and the TCP socket tables of its
	// network namespace. Args: PIDs, validated as integers; each expands to
	// three fixed /proc paths. Used by the docker provider for observed edges.
	CmdProcNetTCP CommandID = "linux.proc-net-tcp"

	// Kubernetes (provider kubernetes). Only `kubectl get` and `kubectl logs`,
	// always with an explicit --context. Args: context, then namespace, pod,
	// container and small integers, each validated.
	//
	// CmdKubeGet lists the resources the provider reads in all namespaces;
	// CmdKubeGetNamespace in one. Args: context [, namespace].
	CmdKubeGet          CommandID = "kube.get"
	CmdKubeGetNamespace CommandID = "kube.get-ns"
	// CmdKubeLogs reads a container's recent log lines. Args: context,
	// namespace, pod, container, window seconds, max lines.
	CmdKubeLogs CommandID = "kube.logs"
	// CmdKubeLogsPrevious reads the end of the previous instance of a
	// restarted container. Args: context, namespace, pod, container, max lines.
	CmdKubeLogsPrevious CommandID = "kube.logs-previous"
)

// KubeResources are the resource kinds CmdKubeGet returns.
const KubeResources = "pods,deployments,statefulsets,daemonsets,jobs,services,events"

// MaxPIDsPerCommand bounds the PIDs one CmdProcNetTCP call takes.
const MaxPIDsPerCommand = 128

// command is an argv template. "{0}", "{1}" … are replaced by arguments that
// must match the corresponding pattern; nothing else is substituted.
type command struct {
	argv []string
	args []*regexp.Regexp
	// each, when set, makes the command variadic: every argument must match
	// eachArg and is substituted for "{}" in each of these words, which are
	// appended to argv. At most maxEach arguments, at least one.
	each    []string
	eachArg *regexp.Regexp
	maxEach int
	// maxOutput overrides MaxOutput for commands with large, structured output.
	maxOutput int
	// kubeEnv passes the user's kubeconfig environment to a local kubectl
	// (see kubeEnvironment).
	kubeEnv bool
}

var (
	smallInt = regexp.MustCompile(`^[0-9]{1,7}$`)
	pid      = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

	// KubeContextPattern matches kubeconfig context names (EKS ARNs, GKE
	// names, user@cluster) but not anything starting with "-".
	KubeContextPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$`)
	// KubeLabelPattern is a DNS label: namespaces, container names.
	KubeLabelPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// kubeSubdomain is a DNS subdomain: pod names.
	kubeSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
)

// kubeMaxOutput caps `kubectl get` output: a cluster's JSON is large.
const kubeMaxOutput = 32 << 20

func kubectl(args ...string) []string {
	return append([]string{"kubectl", "--context={0}", "--request-timeout=20s"}, args...)
}

var commands = map[CommandID]command{
	CmdDockerDialStdio: {argv: []string{"docker", "system", "dial-stdio"}},

	CmdUname:       {argv: []string{"uname", "-srm"}},
	CmdOSRelease:   {argv: []string{"cat", "/etc/os-release"}},
	CmdNproc:       {argv: []string{"nproc"}},
	CmdUptime:      {argv: []string{"cat", "/proc/uptime"}},
	CmdLoadavg:     {argv: []string{"cat", "/proc/loadavg"}},
	CmdMeminfo:     {argv: []string{"cat", "/proc/meminfo"}},
	CmdPressure:    {argv: []string{"grep", "-H", "", "/proc/pressure/cpu", "/proc/pressure/memory", "/proc/pressure/io"}},
	CmdDf:          {argv: []string{"df", "-PkT"}},
	CmdDfInodes:    {argv: []string{"df", "-Pi"}},
	CmdSSListen:    {argv: []string{"ss", "-Htlnp"}},
	CmdUnitsFailed: {argv: []string{"systemctl", "list-units", "--state=failed", "--no-legend", "--plain", "--no-pager"}},
	CmdJournalErrors: {
		// No -q: its hint on stderr tells us when the user may only read
		// part of the journal.
		argv: []string{"journalctl", "--no-pager", "-p", "err", "-o", "json", "--since=-{0}s", "--lines={1}"},
		args: []*regexp.Regexp{smallInt, smallInt},
	},
	CmdProcNetTCP: {
		argv:    []string{"grep", "-H", ""},
		each:    []string{"/proc/{}/cgroup", "/proc/{}/net/tcp", "/proc/{}/net/tcp6"},
		eachArg: pid,
		maxEach: MaxPIDsPerCommand,
	},

	CmdKubeGet: {
		argv:      kubectl("get", KubeResources, "--all-namespaces", "-o", "json"),
		args:      []*regexp.Regexp{KubeContextPattern},
		maxOutput: kubeMaxOutput, kubeEnv: true,
	},
	CmdKubeGetNamespace: {
		argv:      kubectl("get", KubeResources, "--namespace={1}", "-o", "json"),
		args:      []*regexp.Regexp{KubeContextPattern, KubeLabelPattern},
		maxOutput: kubeMaxOutput, kubeEnv: true,
	},
	CmdKubeLogs: {
		argv:    kubectl("--namespace={1}", "logs", "{2}", "--container={3}", "--timestamps", "--since={4}s", "--tail={5}"),
		args:    []*regexp.Regexp{KubeContextPattern, KubeLabelPattern, kubeSubdomain, KubeLabelPattern, smallInt, smallInt},
		kubeEnv: true,
	},
	CmdKubeLogsPrevious: {
		argv:    kubectl("--namespace={1}", "logs", "{2}", "--container={3}", "--timestamps", "--previous", "--tail={4}"),
		args:    []*regexp.Regexp{KubeContextPattern, KubeLabelPattern, kubeSubdomain, KubeLabelPattern, smallInt},
		kubeEnv: true,
	},
}

// outputCap is the stdout cap of a command.
func outputCap(id CommandID) int {
	if c, ok := commands[id]; ok && c.maxOutput > 0 {
		return c.maxOutput
	}
	return MaxOutput
}

// kubeEnvNames and kubeEnvPrefixes are the variables a local kubectl gets in
// addition to PATH and LC_ALL: where the kubeconfig is, and what the
// credential plugins it names (aws, gke-gcloud-auth-plugin, kubelogin) read.
// They only reach kubectl, never output (ADR-011).
var (
	kubeEnvNames    = []string{"HOME", "USER", "KUBECONFIG", "KUBECACHEDIR"}
	kubeEnvPrefixes = []string{"AWS_", "AZURE_", "CLOUDSDK_", "GOOGLE_"}
)

// kubeEnvironment selects the kubectl variables from environ.
func kubeEnvironment(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		pass := slices.Contains(kubeEnvNames, k)
		for _, p := range kubeEnvPrefixes {
			pass = pass || strings.HasPrefix(k, p)
		}
		if pass {
			out = append(out, kv)
		}
	}
	return out
}

// Allowlisted reports whether id names an allowlisted command.
func Allowlisted(id CommandID) bool {
	_, ok := commands[id]
	return ok
}

// CommandArgv returns the argv for an allowlisted command with validated arguments.
func CommandArgv(id CommandID, args ...string) ([]string, error) {
	c, ok := commands[id]
	if !ok {
		return nil, fmt.Errorf("command %q is not allowlisted", id)
	}
	if c.each != nil {
		if len(args) == 0 || len(args) > c.maxEach {
			return nil, fmt.Errorf("command %q takes 1 to %d arguments, got %d", id, c.maxEach, len(args))
		}
		out := append([]string(nil), c.argv...)
		for i, a := range args {
			if !c.eachArg.MatchString(a) {
				return nil, fmt.Errorf("command %q: argument %d %q is not allowed", id, i, a)
			}
			for _, w := range c.each {
				out = append(out, strings.ReplaceAll(w, "{}", a))
			}
		}
		return out, nil
	}
	if len(args) != len(c.args) {
		return nil, fmt.Errorf("command %q takes %d arguments, got %d", id, len(c.args), len(args))
	}
	for i, a := range args {
		if !c.args[i].MatchString(a) {
			return nil, fmt.Errorf("command %q: argument %d %q is not allowed", id, i, a)
		}
	}
	out := make([]string, len(c.argv))
	for i, w := range c.argv {
		for j, a := range args {
			w = strings.ReplaceAll(w, "{"+strconv.Itoa(j)+"}", a)
		}
		out[i] = w
	}
	return out, nil
}

// Result is the outcome of a command that ran. A non-zero exit is not an
// error: tools like grep or df report partial success that way.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	// Truncated is true when stdout exceeded MaxOutput.
	Truncated bool
}

// MaxOutput caps captured stdout; stderr is capped at 64 KiB.
const MaxOutput = 4 << 20

// ErrCommandNotFound means the target has no such program.
var ErrCommandNotFound = errors.New("command not found on target")

// Executor runs allowlisted commands on a target.
type Executor interface {
	Run(ctx context.Context, id CommandID, args ...string) (Result, error)
}

// shellLine quotes argv for the remote shell SSH always runs commands through.
// Every word is single-quoted, so no argument can be interpreted by the shell.
func shellLine(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// cappedWriter keeps the first max bytes and records whether more arrived.
type cappedWriter struct {
	buf       []byte
	max       int
	truncated bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if room := w.max - len(w.buf); room > 0 {
		w.buf = append(w.buf, p[:min(room, len(p))]...)
		if len(p) > room {
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}
