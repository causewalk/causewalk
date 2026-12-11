// Package cli wires the cobra command tree. Commands call the engine and format
// its results; they hold no business logic.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/security"
	"github.com/causewalk/causewalk/internal/version"
)

// Exit codes are part of the public CLI contract (see ARCHITECTURE.md §10).
const (
	ExitOK         = 0
	ExitFindings   = 1
	ExitUsage      = 2
	ExitConnection = 3
	ExitInternal   = 4
)

// usageError marks errors caused by invalid user input.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// NewRootCmd builds the full command tree writing to out and errOut.
func NewRootCmd(out, errOut io.Writer) *cobra.Command {
	return newRootCmd(out, errOut, defaultDeps())
}

func newRootCmd(out, errOut io.Writer, d deps) *cobra.Command {
	root := &cobra.Command{
		Use:   "causewalk",
		Short: "Stop guessing. Start diagnosing.",
		Long: "Stop guessing. Start diagnosing.\n\n" +
			"Causewalk discovers your infrastructure, understands how services depend on\n" +
			"each other and finds the root cause when something breaks.\n\n" +
			"It is local-first, agentless and read-only.\n\n" +
			"Exit codes: 0 ok · 1 findings at or above --fail-on (diagnose, verify) · 2 usage error ·\n" +
			"3 could not connect to any target · 4 internal error. See docs/output.md.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// In a terminal, no arguments opens the TUI; in scripts and pipes, help.
			if d.interactive != nil && d.interactive() {
				f := defaultCollectFlags()
				return d.tui(cmd.Context(), &f)
			}
			return cmd.Help()
		},
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })

	root.AddCommand(newVersionCmd(), newScanCmd(d), newDiagnoseCmd(d), newRulesCmd(d), newTargetCmd(d), newTUICmd(d), newGraphCmd(d), newSnapshotCmd(d), newDiffCmd(d), newMCPCmd(d), newSecretCmd(d), newServiceCmd(d), newVerifyCmd(d), newPluginCmd(d))
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version.String())
		},
	}
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	return run(os.Args[1:], os.Stdout, os.Stderr)
}

func run(args []string, out, errOut io.Writer) int {
	return runWith(args, out, errOut, defaultDeps())
}

func runWith(args []string, out, errOut io.Writer, d deps) int {
	cmd := newRootCmd(out, errOut, d)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			if ee.msg != "" { // findings exit (1) is not an error to report
				fmt.Fprintln(errOut, "Error:", security.String(err.Error()))
			}
			return ee.code
		}
		// Errors can quote DOCKER_HOST, file contents or daemon replies.
		fmt.Fprintln(errOut, "Error:", security.String(err.Error()))
		var ue usageError
		if errors.As(err, &ue) || isCobraUsageError(err) {
			return ExitUsage
		}
		return ExitInternal
	}
	return ExitOK
}

// isCobraUsageError recognises cobra's own argument/command errors, which are not typed.
func isCobraUsageError(err error) bool {
	msg := err.Error()
	for _, prefix := range []string{"unknown command", "unknown flag", "unknown shorthand flag", "accepts ", "requires "} {
		if len(msg) >= len(prefix) && msg[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}
