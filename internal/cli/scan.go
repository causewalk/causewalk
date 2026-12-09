package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/discovery"
	"github.com/stackdoctor/stackdoctor/internal/engine"
	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/providers/docker"
	"github.com/stackdoctor/stackdoctor/internal/report"
	"github.com/stackdoctor/stackdoctor/internal/version"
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
	engine  func(providers []discovery.Provider) *engine.Engine
}

func defaultDeps() deps {
	return deps{
		now:     time.Now,
		dockerE: connection.OSDockerEnv,
		engine: func(p []discovery.Provider) *engine.Engine {
			return engine.New(version.Version, p)
		},
	}
}

func newScanCmd(d deps) *cobra.Command {
	var (
		output     string
		contextArg string
		since      time.Duration
		logLines   int
	)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Discover containers on the local Docker host",
		Long: "Scan connects to the active Docker context (Docker Desktop, Colima, OrbStack or\n" +
			"the Linux socket) without any configuration and lists what it finds.\n\n" +
			"It is read-only: nothing on the host is changed.",
		Example: "  stackdoctor scan\n  stackdoctor scan --context colima\n  stackdoctor scan -o json --since 2h --log-lines 1000",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output != "text" && output != "json" {
				return usageError{fmt.Errorf("invalid --output %q (want text or json)", output)}
			}
			if since <= 0 || since > 7*24*time.Hour {
				return usageError{fmt.Errorf("invalid --since %s (want between 1s and 168h)", since)}
			}
			if logLines < 0 || logLines > 10000 {
				return usageError{fmt.Errorf("invalid --log-lines %d (want 0-10000)", logLines)}
			}
			tail := logLines
			if tail == 0 {
				tail = -1 // engine: negative disables logs
			}
			env, err := d.dockerE()
			if err != nil {
				return err
			}
			target := model.Target{Name: "local", Connection: model.ConnectionSpec{Type: model.ConnLocal}}
			if contextArg != "" {
				target.Connection = model.ConnectionSpec{Type: model.ConnDockerContext, Context: contextArg}
			}

			dp := docker.New(env, d.now)
			defer dp.Close()
			r, err := d.engine([]discovery.Provider{dp}).Scan(cmd.Context(), engine.ScanRequest{
				Targets: []model.Target{target}, Window: since, LogTail: tail,
			})
			if err != nil {
				return usageError{err}
			}

			out := cmd.OutOrStdout()
			if output == "json" {
				err = report.JSON(out, r)
			} else {
				err = report.ScanText(out, r, d.now())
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
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	cmd.Flags().StringVar(&contextArg, "context", "", "Docker context to use instead of the active one")
	cmd.Flags().DurationVar(&since, "since", engine.DefaultWindow, "how far back to collect logs and events")
	cmd.Flags().IntVar(&logLines, "log-lines", engine.DefaultLogTail, "max log lines per container (0 disables logs)")
	return cmd
}
