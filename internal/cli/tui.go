package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
	"github.com/causewalk/causewalk/internal/tui"
)

// errNotInteractive is returned when the TUI is asked for without a terminal.
var errNotInteractive = errors.New("the TUI needs an interactive terminal; use `causewalk scan` or `causewalk diagnose` in scripts and pipes")

func newTUICmd(d deps) *cobra.Command {
	var f collectFlags
	cmd := &cobra.Command{
		Use:   "tui",
		Short: "Explore services, logs and findings interactively",
		Long: "The TUI scans and diagnoses like `causewalk diagnose`, then lets you browse\n" +
			"the workspace: targets, hosts and services in a tree, each service's state,\n" +
			"dependencies, findings and logs, and the full diagnosis.\n\n" +
			"Keys: ↑↓ move · Enter details · l logs · D diagnosis · S services · r rescan ·\n" +
			"? help · q quit. On the logs screen, F follows new lines live (Docker\n" +
			"containers). It is read-only like every other command.\n\n" +
			"Running `causewalk` without arguments in a terminal opens the TUI.",
		Example: "  causewalk tui\n  causewalk tui -t prod-app --since 2h",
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
	// Log times in the zone of the clock in the header ("scanned 14:32").
	style.Location = time.Local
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
		Follow: func(ctx context.Context, svc model.Service, emit func(model.LogLine)) error {
			for _, t := range req.Targets {
				if t.Name == svc.Target {
					return eng.FollowLogs(ctx, t, svc, emit)
				}
			}
			return fmt.Errorf("target %s is not part of this scan", svc.Target)
		},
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
