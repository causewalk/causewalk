package cli

import (
	"context"
	"errors"
	"os"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/engine"
	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/report"
	"github.com/stackdoctor/stackdoctor/internal/tui"
)

// errNotInteractive is returned when the TUI is asked for without a terminal.
var errNotInteractive = errors.New("the TUI needs an interactive terminal; use `stackdoctor scan` or `stackdoctor diagnose` in scripts and pipes")

func newTUICmd(d deps) *cobra.Command {
	var f collectFlags
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Explore services, logs and findings interactively",
		Long: "The TUI scans and diagnoses like `stackdoctor diagnose`, then lets you browse\n" +
			"the workspace: targets, hosts and services in a tree, each service's state,\n" +
			"dependencies, findings and logs, and the full diagnosis.\n\n" +
			"Keys: ↑↓ move · Enter details · l logs · D diagnosis · S services · r rescan ·\n" +
			"? help · q quit. It is read-only like every other command.\n\n" +
			"Running `stackdoctor` without arguments in a terminal opens the TUI.",
		Example: "  stackdoctor tui\n  stackdoctor tui -t prod-app --since 2h",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return d.tui(cmd.Context(), &f)
		},
	}
	f.registerCollect(cmd)
	return cmd
}

// defaultCollectFlags are the flag defaults, for running the TUI from the root command.
func defaultCollectFlags() collectFlags {
	return collectFlags{output: "text", color: colorAuto, since: engine.DefaultWindow, logLines: engine.DefaultLogTail}
}

func (d deps) tui(ctx context.Context, f *collectFlags) error {
	if d.interactive == nil || !d.interactive() || d.runTUI == nil {
		return usageError{errNotInteractive}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	style, err := tuiStyle(f.color, d.getenv)
	if err != nil {
		return err
	}
	eng, req, cleanup, err := d.prepare(f)
	if err != nil {
		return err
	}
	defer cleanup()
	return d.runTUI(ctx, tui.Options{
		Load:         func(ctx context.Context) (model.Report, error) { return eng.Diagnose(ctx, req) },
		RulesChecked: eng.RuleCount(),
		Style:        style,
		Now:          d.now,
		Window:       req.Window,
	})
}

// tuiStyle is styleFor for a terminal we already know is interactive.
func tuiStyle(mode string, getenv func(string) string) (report.Style, error) {
	if mode == colorAuto {
		if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
			return report.Style{}, nil
		}
		return report.Style{Color: true}, nil
	}
	return styleFor(mode, nil, getenv)
}

func defaultRunTUI(ctx context.Context, opt tui.Options) error {
	return tui.Run(ctx, os.Stdin, os.Stdout, opt)
}

func stdioInteractive() bool { return isTerminal(os.Stdin) && isTerminal(os.Stdout) }
