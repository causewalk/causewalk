package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/engine"
	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/report"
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
			"Compose depends_on and stackdoctor.depends-on labels, runs the diagnostic rules\n" +
			"and links symptoms to their likely cause.\n\n" +
			"Results are candidates with evidence and confidence, not certainties. Suggested\n" +
			"steps are never run; StackDoctor only reads.\n\n" +
			"Exit codes: 0 no finding at or above --fail-on, 1 findings at or above --fail-on,\n" +
			"2 usage error, 3 could not connect to any target, 4 internal error.",
		Example: "  stackdoctor diagnose\n  stackdoctor diagnose --since 2h\n  stackdoctor diagnose -o json --fail-on error",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := f.validate(); err != nil {
				return err
			}
			minSev, err := model.ParseSeverity(minSeverity)
			if err != nil {
				return usageError{fmt.Errorf("invalid --min-severity: %w", err)}
			}
			failSev, err := model.ParseSeverity(failOn)
			if err != nil {
				return usageError{fmt.Errorf("invalid --fail-on: %w", err)}
			}
			ps, closeAll, err := d.providers()
			if err != nil {
				return err
			}
			defer closeAll()
			eng, err := d.engine(ps)
			if err != nil {
				return err
			}
			r, err := eng.Diagnose(cmd.Context(), f.request())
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
	f.register(cmd)
	cmd.Flags().StringVar(&minSeverity, "min-severity", string(model.SeverityWarning), "hide findings below this severity in text output (info|warning|error|critical)")
	cmd.Flags().StringVar(&failOn, "fail-on", string(model.SeverityCritical), "exit with code 1 if any finding is at least this severe")
	return cmd
}
