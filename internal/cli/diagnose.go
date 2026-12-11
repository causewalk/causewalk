package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
)

func newDiagnoseCmd(d deps) *cobra.Command {
	var (
		f           collectFlags
		minSeverity string
		failOn      string
	)
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "Find the likely root cause of failing services",
		Long: "Diagnose scans the active Docker context, builds the dependency graph from\n" +
			"Compose depends_on and causewalk.depends-on labels, runs the diagnostic rules\n" +
			"and links symptoms to their likely cause.\n\n" +
			"Results are candidates with evidence and confidence, not certainties. Suggested\n" +
			"steps are never run; Causewalk only reads.\n\n" +
			"Exit codes: 0 no finding at or above --fail-on, 1 findings at or above --fail-on,\n" +
			"2 usage error, 3 could not connect to any target, 4 internal error.",
		Example: "  causewalk diagnose\n  causewalk diagnose --since 2h\n  causewalk diagnose -o json --fail-on error\n  causewalk diagnose -o markdown > diagnosis.md",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			minSev, err := model.ParseSeverity(minSeverity)
			if err != nil {
				return usageError{fmt.Errorf("invalid --min-severity: %w", err)}
			}
			failSev, err := model.ParseSeverity(failOn)
			if err != nil {
				return usageError{fmt.Errorf("invalid --fail-on: %w", err)}
			}
			eng, req, cleanup, err := d.prepare(&f)
			if err != nil {
				return err
			}
			defer cleanup()
			r, err := eng.Diagnose(cmd.Context(), req)
			if err != nil {
				return usageError{err}
			}

			out := cmd.OutOrStdout()
			switch f.output {
			case "json":
				err = report.JSON(out, r)
			case "markdown":
				err = report.DiagnoseMarkdown(out, r, report.DiagnoseOptions{
					MinSeverity: minSev, RulesChecked: eng.RuleCount(),
				})
			default:
				style, serr := styleFor(f.color, out, d.getenv)
				if serr != nil {
					return serr
				}
				err = report.DiagnoseText(out, r, report.DiagnoseOptions{
					Now: d.now(), MinSeverity: minSev, RulesChecked: eng.RuleCount(), Style: style,
				})
			}
			if err != nil {
				return err
			}
			if engine.UnreachableEverywhere(r) {
				return exitError{code: ExitConnection, msg: "could not connect to any target"}
			}
			for _, fd := range r.Findings {
				if fd.Severity.AtLeast(failSev) {
					return exitError{code: ExitFindings}
				}
			}
			return nil
		},
	}
	f.markdown = true
	f.register(cmd)
	cmd.Flags().StringVar(&minSeverity, "min-severity", string(model.SeverityWarning), "hide findings below this severity in text and markdown output (info|warning|error|critical)")
	cmd.Flags().StringVar(&failOn, "fail-on", string(model.SeverityCritical), "exit with code 1 if any finding is at least this severe")
	return cmd
}
