package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/plugin"
	"github.com/causewalk/causewalk/internal/providers/docker"
	"github.com/causewalk/causewalk/internal/providers/endpoint"
	"github.com/causewalk/causewalk/internal/providers/kubernetes"
	"github.com/causewalk/causewalk/internal/providers/linux"
	"github.com/causewalk/causewalk/internal/providers/postgres"
	"github.com/causewalk/causewalk/internal/providers/redis"
	"github.com/causewalk/causewalk/internal/report"
	"github.com/causewalk/causewalk/internal/tui"
	"github.com/causewalk/causewalk/internal/version"
)

// exitError carries a specific exit code after output was already written.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

// deps are the external dependencies of CLI commands, replaceable in tests.
type deps struct {
	now     func() time.Time
	dockerE func() (connection.DockerEnv, error)
	engine  func(providers []discovery.Provider, opts ...engine.Option) (*engine.Engine, error)
	getenv  func(string) string
	sshEnv  func() (connection.SSHEnv, error)
	// configPath is the user config file holding saved targets.
	configPath func() (string, error)
	// hostProviders are the providers besides Docker (linux). Tests leave it
	// nil so results do not depend on the machine running them.
	hostProviders func() []discovery.Provider
	// cwd is where the search for causewalk.yaml starts; nil in tests
	// unless a test sets it.
	cwd func() (string, error)
	// snapshotDir is where snapshots are stored.
	snapshotDir func() (string, error)
	// interactive reports whether stdin and stdout are a terminal; runTUI
	// starts the TUI. Nil in tests unless a test sets them.
	interactive func() bool
	runTUI      func(context.Context, tui.Options) error
	// secrets is the OS keyring for database passwords; nil in tests, which
	// also leaves the postgres and redis providers out.
	secrets connection.Secrets
	// wait and clock pace verify; nil means a real timer and time.Now.
	wait  func(context.Context, time.Duration) error
	clock func() time.Time
}

func defaultDeps() deps {
	return deps{
		now:         time.Now,
		dockerE:     connection.OSDockerEnv,
		getenv:      os.Getenv,
		sshEnv:      connection.OSSSHEnv,
		interactive: stdioInteractive,
		cwd:         os.Getwd,
		snapshotDir: defaultSnapshotDir,
		runTUI:      defaultRunTUI,
		secrets:     connection.OSKeyring{},
		hostProviders: func() []discovery.Provider {
			return []discovery.Provider{linux.New(time.Now)}
		},
		configPath: func() (string, error) {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("find home directory: %w", err)
			}
			return config.Path(os.Getenv, home), nil
		},
		engine: func(p []discovery.Provider, opts ...engine.Option) (*engine.Engine, error) {
			diag, err := builtinDiagnostics()
			if err != nil {
				return nil, err
			}
			return engine.New(version.Info().Version, p, append([]engine.Option{engine.WithDiagnostics(diag)}, opts...)...), nil
		},
	}
}

// collectFlags are shared by commands that scan a target (scan, diagnose).
type collectFlags struct {
	color      string
	output     string
	contextArg string
	since      time.Duration
	logLines   int
	targets    []string
	acceptNew  bool
	env        string
	configFile string
	// markdown allows -o markdown (diagnose, verify); set before register.
	markdown bool
	// preset targets bypass resolution (diff rescanning a snapshot's targets).
	preset      []model.Target
	presetScope scope
}

func (f *collectFlags) register(cmd *cobra.Command) {
	usage := "output format: text or json"
	if f.markdown {
		usage = "output format: text, json or markdown (for tickets, pull requests and CI job summaries)"
	}
	cmd.Flags().StringVarP(&f.output, "output", "o", "text", usage)
	f.registerCollect(cmd)
}

// registerCollect registers the flags that select and bound what is collected
// (everything but --output), shared with the TUI.
func (f *collectFlags) registerCollect(cmd *cobra.Command) {
	f.output = "text"
	cmd.Flags().StringVar(&f.color, "color", colorAuto, "colour in text output: auto (only on a terminal), always or never; NO_COLOR is honoured")
	cmd.Flags().StringVar(&f.contextArg, "context", "", "Docker context to use instead of the active one")
	cmd.Flags().StringArrayVarP(&f.targets, "target", "t", nil,
		"target to scan: a name from `causewalk target list`, an ~/.ssh/config alias, user@host[:port] or \"local\" (repeatable)")
	cmd.Flags().StringVarP(&f.env, "env", "e", "",
		"scan every target of this environment of the workspace file (causewalk.yaml)")
	cmd.Flags().StringVar(&f.configFile, "config", "",
		"workspace file to use instead of the causewalk.yaml found in this directory or above")
	cmd.Flags().BoolVar(&f.acceptNew, "accept-new-host", false,
		"trust and record the SSH host key of a host not yet in known_hosts (verify its fingerprint first); a changed key is always refused")
	cmd.Flags().DurationVar(&f.since, "since", engine.DefaultWindow, "how far back to collect logs and events")
	cmd.Flags().IntVar(&f.logLines, "log-lines", engine.DefaultLogTail, "max log lines per container (0 disables logs)")
}

func (f *collectFlags) validate() error {
	switch {
	case f.output == "text" || f.output == "json":
	case f.output == "markdown" && f.markdown:
	case f.markdown:
		return usageError{fmt.Errorf("invalid --output %q (want text, json or markdown)", f.output)}
	default:
		return usageError{fmt.Errorf("invalid --output %q (want text or json)", f.output)}
	}
	if f.color != colorAuto && f.color != colorAlways && f.color != colorNever {
		return usageError{fmt.Errorf("invalid --color %q (want auto, always or never)", f.color)}
	}
	if f.since <= 0 || f.since > 7*24*time.Hour {
		return usageError{fmt.Errorf("invalid --since %s (want between 1s and 168h)", f.since)}
	}
	if f.logLines < 0 || f.logLines > 10000 {
		return usageError{fmt.Errorf("invalid --log-lines %d (want 0-10000)", f.logLines)}
	}
	if f.contextArg != "" && len(f.targets) > 0 {
		return usageError{errors.New("use either --context or --target, not both")}
	}
	return nil
}

// request builds the scan request from the flags; see targets.go for how
// targets are resolved.
func (d deps) request(f *collectFlags) (engine.ScanRequest, scope, error) {
	tail := f.logLines
	if tail == 0 {
		tail = -1 // engine: negative disables logs
	}
	targets, sc, err := d.resolveTargets(f)
	if err != nil {
		return engine.ScanRequest{}, scope{}, err
	}
	return engine.ScanRequest{Targets: targets, Window: f.since, LogTail: tail, Workspace: sc.workspace, Environment: sc.env}, sc, nil
}

// prepare validates flags and builds the providers, engine and request shared
// by scan and diagnose. The caller runs cleanup.
func (d deps) prepare(f *collectFlags) (*engine.Engine, engine.ScanRequest, func(), error) {
	if err := f.validate(); err != nil {
		return nil, engine.ScanRequest{}, nil, err
	}
	req, sc, err := d.request(f)
	if err != nil {
		return nil, engine.ScanRequest{}, nil, err
	}
	var opts []engine.Option
	if sc.settings != nil {
		opts = append(opts, engine.WithSettings(*sc.settings))
	}
	if needsSSH(req.Targets) {
		env, err := d.sshEnv()
		if err != nil {
			return nil, engine.ScanRequest{}, nil, err
		}
		opts = append(opts, engine.WithSSH(connection.SSHOptions{Env: env, AcceptNewHost: f.acceptNew}))
	}
	community, issues, err := d.communityRules()
	if err != nil {
		return nil, engine.ScanRequest{}, nil, err
	}
	if len(community) > 0 || len(issues) > 0 {
		diag, err := diagnosticsWith(community)
		if err != nil {
			return nil, engine.ScanRequest{}, nil, err
		}
		opts = append(opts, engine.WithDiagnostics(diag), engine.WithRuleIssues(issues))
	}
	ps, closeAll, err := d.providers()
	if err != nil {
		return nil, engine.ScanRequest{}, nil, err
	}
	eng, err := d.engine(ps, opts...)
	if err != nil {
		closeAll()
		return nil, engine.ScanRequest{}, nil, err
	}
	return eng, req, closeAll, nil
}

// providers builds the provider set for a run; the caller closes it.
func (d deps) providers() ([]discovery.Provider, func(), error) {
	env, err := d.dockerE()
	if err != nil {
		return nil, nil, err
	}
	dp := docker.New(env, d.now)
	ps := []discovery.Provider{dp, endpoint.New(d.now), kubernetes.New(d.now)}
	if d.hostProviders != nil {
		ps = append(ps, d.hostProviders()...)
	}
	if d.secrets != nil {
		ps = append(ps, postgres.New(d.secrets, d.now), redis.New(d.secrets, d.now))
	}
	pl, err := d.plugins()
	if err != nil {
		dp.Close()
		return nil, nil, err
	}
	ps = append(ps, plugin.Providers(pl, version.Info().Version, d.now)...)
	return ps, func() { dp.Close() }, nil
}

// plugins lists the installed plugins with their trust status. Only trusted,
// unchanged ones run; the others report a gap on every target.
func (d deps) plugins() ([]plugin.Installed, error) {
	cfg, path, err := d.loadConfig()
	if err != nil {
		return nil, err
	}
	return plugin.Scan(config.PluginsDir(path), cfg.Plugins)
}

func newScanCmd(d deps) *cobra.Command {
	var f collectFlags
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Discover containers on the local Docker host or over SSH",
		Long: "Scan connects to the active Docker context (Docker Desktop, Colima, OrbStack or\n" +
			"the Linux socket) without any configuration and lists what it finds.\n\n" +
			"With -t it reaches remote hosts over SSH instead: nothing is installed there.\n" +
			"Host keys are checked against known_hosts; auth uses ssh-agent and your keys.\n\n" +
			"It is read-only: nothing on the host is changed.",
		Example: "  causewalk scan\n  causewalk scan --context colima\n  causewalk scan -t prod-app          # ~/.ssh/config alias or saved target\n" +
			"  causewalk scan -t deploy@10.0.0.5 -t deploy@10.0.0.6\n  causewalk scan -o json --since 2h --log-lines 1000",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, req, cleanup, err := d.prepare(&f)
			if err != nil {
				return err
			}
			defer cleanup()
			r, err := eng.Scan(cmd.Context(), req)
			if err != nil {
				return usageError{err}
			}

			out := cmd.OutOrStdout()
			if f.output == "json" {
				err = report.JSON(out, r)
			} else {
				style, serr := styleFor(f.color, out, d.getenv)
				if serr != nil {
					return serr
				}
				err = report.ScanText(out, r, report.TextOptions{Now: d.now(), Style: style})
			}
			if err != nil {
				return err
			}
			if engine.UnreachableEverywhere(r) {
				return exitError{code: ExitConnection, msg: "could not connect to any target"}
			}
			return nil
		},
	}
	f.register(cmd)
	return cmd
}
