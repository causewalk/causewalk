package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/report"
)

// Limits of verify's flags.
const (
	maxVerifyTimeout = time.Hour
	minVerifyEvery   = time.Second
)

func newVerifyCmd(d deps) *cobra.Command {
	var (
		f           collectFlags
		timeout     time.Duration
		interval    time.Duration
		failOn      string
		minSeverity string
		quiet       bool
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Wait for services to settle and fail if problems remain (CI/CD gate)",
		Long: "Verify diagnoses the targets repeatedly until every container has settled\n" +
			"(none created, restarting or with a health check still starting) and no finding\n" +
			"is at or above --fail-on, or until --timeout. Run it after a deploy: a stack that\n" +
			"is still starting gets time, one that stays broken fails the job with the evidence.\n\n" +
			"Progress goes to stderr; the last report goes to stdout (-o json for the same\n" +
			"JSON as diagnose, -o markdown for a CI job summary). Logs are read from the\n" +
			"last --since (default 5m), so errors from before the deploy do not fail it.\n\n" +
			"Exit codes: 0 passed, 1 findings at or above --fail-on or services not settled at\n" +
			"the timeout, 2 usage error, 3 could not connect to any target, 4 internal error.",
		Example: "  causewalk verify -t prod --timeout 3m\n" +
			"  causewalk verify --env staging --fail-on critical -o json > verify.json\n" +
			"  causewalk verify -t prod -o markdown >> \"$GITHUB_STEP_SUMMARY\"",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			failSev, err := model.ParseSeverity(failOn)
			if err != nil {
				return usageError{fmt.Errorf("invalid --fail-on: %w", err)}
			}
			minSev, err := model.ParseSeverity(minSeverity)
			if err != nil {
				return usageError{fmt.Errorf("invalid --min-severity: %w", err)}
			}
			if timeout <= 0 || timeout > maxVerifyTimeout {
				return usageError{fmt.Errorf("invalid --timeout %s (want between 1s and %s)", timeout, maxVerifyTimeout)}
			}
			if interval < minVerifyEvery || interval > timeout {
				return usageError{fmt.Errorf("invalid --interval %s (want between %s and --timeout)", interval, minVerifyEvery)}
			}
			eng, req, cleanup, err := d.prepare(&f)
			if err != nil {
				return err
			}
			defer cleanup()

			errOut := cmd.ErrOrStderr()
			opt := engine.VerifyOptions{Timeout: timeout, Interval: interval, FailOn: failSev, Wait: d.wait, Clock: d.clock}
			if !quiet {
				opt.OnRound = func(r engine.VerifyRound) { progress(errOut, r, failSev) }
			}
			res, err := eng.Verify(cmd.Context(), req, opt)
			if err != nil {
				return usageError{err}
			}

			out := cmd.OutOrStdout()
			switch f.output {
			case "json":
				err = report.JSON(out, res.Report)
			case "markdown":
				err = report.DiagnoseMarkdown(out, res.Report, report.DiagnoseOptions{
					MinSeverity: minSev, RulesChecked: eng.RuleCount(),
				})
			default:
				style, serr := styleFor(f.color, out, d.getenv)
				if serr != nil {
					return serr
				}
				err = report.DiagnoseText(out, res.Report, report.DiagnoseOptions{
					Now: d.now(), MinSeverity: minSev, RulesChecked: eng.RuleCount(), Style: style,
				})
			}
			if err != nil {
				return err
			}
			switch {
			case res.Passed:
				fmt.Fprintf(errOut, "✓ verify passed after %s (round %d)\n", round(res.Last.Elapsed), res.Last.N)
				return nil
			case res.Last.Unreachable:
				return exitError{code: ExitConnection, msg: fmt.Sprintf("verify failed: could not connect to any target within %s", timeout)}
			default:
				return exitError{code: ExitFindings, msg: "verify failed after " + timeout.String() + ": " + reasons(res.Last, failSev)}
			}
		},
	}
	f.markdown = true
	f.register(cmd)
	// Verify judges the deploy that just happened: a shorter log window by default.
	if fl := cmd.Flags().Lookup("since"); fl != nil {
		_ = fl.Value.Set("5m")
		fl.DefValue = "5m"
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Minute, "how long to wait for services to settle and findings to clear (max 1h)")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "pause between rounds")
	cmd.Flags().StringVar(&failOn, "fail-on", string(model.SeverityError), "fail on findings at least this severe (info|warning|error|critical)")
	cmd.Flags().StringVar(&minSeverity, "min-severity", string(model.SeverityWarning), "hide findings below this severity in text and markdown output")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "no progress lines on stderr")
	return cmd
}

func progress(w io.Writer, r engine.VerifyRound, failOn model.Severity) {
	if r.Passed() {
		return
	}
	fmt.Fprintf(w, "round %d (%s): %s\n", r.N, round(r.Elapsed), reasons(r, failOn))
}

// reasons says in one line why a round did not pass.
func reasons(r engine.VerifyRound, failOn model.Severity) string {
	var parts []string
	if r.Unreachable {
		parts = append(parts, "no target reachable")
	}
	if n := len(r.Pending); n > 0 {
		parts = append(parts, fmt.Sprintf("%s not settled (%s)", plural(n, "service"), firstN(r.Pending, 3)))
	}
	if n := len(r.Failing); n > 0 {
		titles := make([]string, 0, n)
		for _, f := range r.Failing {
			t := f.Title
			if len(f.Services) > 0 {
				_, _, name, _ := f.Services[0].Parts()
				t += " on " + name
			}
			titles = append(titles, t)
		}
		parts = append(parts, fmt.Sprintf("%s at or above %s (%s)", plural(n, "finding"), failOn, firstN(titles, 3)))
	}
	return strings.Join(parts, "; ")
}

func firstN(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return strings.Join(s[:n], ", ") + fmt.Sprintf(" and %d more", len(s)-n)
}

func round(d time.Duration) time.Duration { return d.Round(time.Second) }
