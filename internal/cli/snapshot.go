package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
	"github.com/causewalk/causewalk/internal/snapshot"
)

func defaultSnapshotDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return snapshot.Dir(os.Getenv, home, runtime.GOOS), nil
}

func (d deps) store() (snapshot.Store, error) {
	dir, err := d.snapshotDir()
	if err != nil {
		return snapshot.Store{}, err
	}
	return snapshot.Store{Dir: dir}, nil
}

func newSnapshotCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Save, list, show and delete snapshots for `causewalk diff`",
		Long: "A snapshot records the state and configuration of every service: image, environment,\n" +
			"limits (memory, CPU, JVM heap), ports, mounts, networks, health check, health, restarts,\n" +
			"host facts, dependencies and findings. Logs, events and the journal are not kept.\n\n" +
			"Snapshots are redacted before they are written (secret values become ****) and are\n" +
			"stored only on this machine, never on the targets.",
	}
	cmd.AddCommand(newSnapshotCreateCmd(d), newSnapshotListCmd(d), newSnapshotShowCmd(d), newSnapshotDeleteCmd(d))
	return cmd
}

func newSnapshotCreateCmd(d deps) *cobra.Command {
	var (
		f     collectFlags
		name  string
		force bool
	)
	cmd := &cobra.Command{
		Use:     "create",
		Short:   "Scan the targets and save a snapshot",
		Example: "  causewalk snapshot create --name before-deploy\n  causewalk snapshot create --env production --name release-42",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if name == "" {
				name = snapshot.DefaultName(d.now())
			}
			if err := model.ValidateName("snapshot", name); err != nil {
				return usageError{err}
			}
			st, err := d.store()
			if err != nil {
				return err
			}
			eng, req, cleanup, err := d.prepare(&f)
			if err != nil {
				return err
			}
			defer cleanup()
			sn, err := eng.Snapshot(cmd.Context(), name, req)
			if err != nil {
				return usageError{err}
			}
			if engine.UnreachableEverywhere(sn.Report) {
				var msgs []string
				for _, e := range sn.Report.Errors {
					msgs = append(msgs, e.Target+": "+e.Message)
				}
				return exitError{code: ExitConnection, msg: "could not connect to any target; no snapshot saved\n" + strings.Join(msgs, "\n")}
			}
			path, err := st.Save(sn, force)
			if errors.Is(err, snapshot.ErrExists) {
				return usageError{err}
			}
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Saved snapshot %s/%s: %s, %s, %s.\n", sn.Workspace(), sn.Name,
				count(len(sn.Report.Targets), "target"), count(len(sn.Report.Services), "service"), count(len(sn.Report.Findings), "finding"))
			if _, _, failed := report.TargetStatus(sn.Report); len(failed) > 0 {
				fmt.Fprintf(out, "Not reachable, not in the snapshot: %s.\n", strings.Join(failed, ", "))
			}
			fmt.Fprintf(out, "File: %s\nCompare later with: causewalk diff %s\n", path, sn.Name)
			return nil
		},
	}
	f.registerCollect(cmd)
	cmd.Flags().StringVar(&name, "name", "", "snapshot name (default: the current time, e.g. 20261210-140305)")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing snapshot with the same name")
	_ = cmd.Flags().MarkHidden("color")
	return cmd
}

func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func newSnapshotListCmd(d deps) *cobra.Command {
	var color string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List saved snapshots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := d.store()
			if err != nil {
				return err
			}
			entries, err := st.List()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(entries) == 0 {
				fmt.Fprintf(out, "No snapshots in %s.\nSave one with: causewalk snapshot create --name NAME\n", st.Dir)
				return nil
			}
			style, err := styleFor(color, out, d.getenv)
			if err != nil {
				return err
			}
			rows := make([]report.SnapshotRow, len(entries))
			for i, e := range entries {
				r := e.Snapshot.Report
				rows[i] = report.SnapshotRow{Workspace: e.Workspace, Name: e.Name, CreatedAt: e.Snapshot.CreatedAt,
					Targets: r.Targets, Services: len(r.Services), Findings: len(r.Findings), Size: e.Size, Err: e.Err}
			}
			if err := report.SnapshotList(out, rows, style); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nDirectory: %s\n", st.Dir)
			return nil
		},
	}
	cmd.Flags().StringVar(&color, "color", colorAuto, "colour: auto, always or never")
	return cmd
}

func newSnapshotShowCmd(d deps) *cobra.Command {
	var output, color string
	cmd := &cobra.Command{
		Use:   "show NAME",
		Short: "Print a saved snapshot (NAME or WORKSPACE/NAME)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if output != "text" && output != "json" {
				return usageError{fmt.Errorf("invalid --output %q (want text or json)", output)}
			}
			st, err := d.store()
			if err != nil {
				return err
			}
			e, err := st.Find(args[0])
			if err != nil {
				return usageError{err}
			}
			out := cmd.OutOrStdout()
			if output == "json" {
				return report.JSON(out, e.Snapshot.Report)
			}
			style, err := styleFor(color, out, d.getenv)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Snapshot %s · taken %s · %s\n\n", e.Ref(), e.Snapshot.CreatedAt.Local().Format("2006-01-02 15:04:05"), e.Path)
			return report.ScanText(out, e.Snapshot.Report, report.TextOptions{Now: e.Snapshot.CreatedAt, Style: style})
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json (the stored report)")
	cmd.Flags().StringVar(&color, "color", colorAuto, "colour: auto, always or never")
	return cmd
}

func newSnapshotDeleteCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "delete NAME...",
		Short: "Delete saved snapshots (NAME or WORKSPACE/NAME)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := d.store()
			if err != nil {
				return err
			}
			for _, ref := range args {
				e, err := st.Delete(ref)
				if err != nil {
					return usageError{err}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Deleted snapshot %s.\n", e.Ref())
			}
			return nil
		},
	}
}

func newDiffCmd(d deps) *cobra.Command {
	var (
		f        collectFlags
		output   string
		exitCode bool
	)
	cmd := &cobra.Command{
		Use:   "diff FROM [TO]",
		Short: "Show what changed between two snapshots, or since a snapshot",
		Long: "Diff compares two snapshots service by service: image (and image ID for re-pushed\n" +
			"tags), environment variables, memory/CPU limits, JVM heap, ports, mounts, networks,\n" +
			"health check, status, health, restarts; host facts; findings and dependencies.\n\n" +
			"With one snapshot it scans now and compares against that. Without -t/--env the live\n" +
			"scan uses the snapshot's environment or targets.\n\n" +
			"Secret values are masked in snapshots, so a changed password does not show up.",
		Example: "  causewalk diff before-deploy after-deploy\n  causewalk diff before-deploy\n" +
			"  causewalk diff release-41 release-42 -o markdown > changes.md\n  causewalk diff before-deploy --exit-code",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch output {
			case "text", "json", "markdown":
			default:
				return usageError{fmt.Errorf("invalid --output %q (want text, json or markdown)", output)}
			}
			var to string
			if len(args) == 2 {
				if f.env != "" || len(f.targets) > 0 || f.contextArg != "" {
					return usageError{errors.New("-t, --env and --context select a live scan: use them with one snapshot")}
				}
				to = args[1]
			}
			diff, unreachable, err := d.compare(cmd.Context(), &f, args[0], to)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			switch output {
			case "json":
				err = report.DiffJSON(out, diff)
			case "markdown":
				err = report.DiffMarkdown(out, diff)
			default:
				style, serr := styleFor(f.color, out, d.getenv)
				if serr != nil {
					return serr
				}
				err = report.DiffText(out, diff, style)
			}
			if err != nil {
				return err
			}
			if unreachable {
				return exitError{code: ExitConnection, msg: "could not connect to any target"}
			}
			if exitCode && !snapshot.Empty(diff) {
				return exitError{code: ExitFindings}
			}
			return nil
		},
	}
	f.registerCollect(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text, json or markdown")
	cmd.Flags().BoolVar(&exitCode, "exit-code", false, "exit 1 when there are changes (for scripts and CI)")
	return cmd
}

// compare diffs snapshot from against snapshot to, or, with to empty, against
// a live scan. Without -t/--env the live scan uses the snapshot's environment
// or targets. unreachable reports that the live scan reached no target.
func (d deps) compare(ctx context.Context, f *collectFlags, fromRef, toRef string) (model.Diff, bool, error) {
	st, err := d.store()
	if err != nil {
		return model.Diff{}, false, err
	}
	from, err := st.Find(fromRef)
	if err != nil {
		return model.Diff{}, false, usageError{err}
	}
	var to snapshot.Side
	unreachable := false
	if toRef != "" {
		e, err := st.Find(toRef)
		if err != nil {
			return model.Diff{}, false, usageError{err}
		}
		to = snapshot.Side{Name: e.Name, Report: e.Snapshot.Report}
	} else {
		r := from.Snapshot.Report
		if f.env == "" && len(f.targets) == 0 && f.contextArg == "" {
			switch {
			case r.Environment != "":
				f.env = r.Environment
			case len(from.Snapshot.Targets) > 0:
				// The same hosts, reached the same way (user@host as given).
				f.preset = from.Snapshot.Targets
				f.presetScope = scope{workspace: r.Workspace}
			case len(r.Targets) > 1 || len(r.Targets) == 1 && r.Targets[0] != "local":
				f.targets = r.Targets
			}
		}
		eng, req, cleanup, err := d.prepare(f)
		if err != nil {
			return model.Diff{}, false, err
		}
		defer cleanup()
		sn, err := eng.Snapshot(ctx, "now", req)
		if err != nil {
			return model.Diff{}, false, usageError{err}
		}
		unreachable = engine.UnreachableEverywhere(sn.Report)
		to = snapshot.Side{Name: "now", Report: sn.Report}
	}
	return snapshot.Compare(snapshot.Side{Name: from.Name, Report: from.Snapshot.Report}, to), unreachable, nil
}
