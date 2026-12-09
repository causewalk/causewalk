package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/diagnostics"
	"github.com/stackdoctor/stackdoctor/rules"
)

// builtinRules loads the embedded rules. They are validated in CI, so an error
// here means a broken build and is reported as internal.
func builtinRules() ([]*diagnostics.Rule, error) {
	rs, err := diagnostics.LoadFS(rules.Builtin(), "builtin")
	if err != nil {
		return nil, fmt.Errorf("built-in rules are invalid: %w", err)
	}
	return rs, nil
}

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List, show and validate diagnostic rules",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newRulesListCmd(), newRulesShowCmd(), newRulesValidateCmd())
	return cmd
}

type ruleSummary struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Role        string   `json:"role"`
	ServiceType []string `json:"service_type,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Source      string   `json:"source"`
}

func summarize(r *diagnostics.Rule) ruleSummary {
	return ruleSummary{
		ID: r.ID, Name: r.Name, Severity: string(r.Severity), Confidence: string(r.Confidence),
		Role: string(r.Role), ServiceType: r.Match.ServiceType, Tags: r.Tags, Source: r.Source,
	}
}

func newRulesListCmd() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List built-in diagnostic rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output != "text" && output != "json" {
				return usageError{fmt.Errorf("invalid --output %q (want text or json)", output)}
			}
			rs, err := builtinRules()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if output == "json" {
				list := make([]ruleSummary, len(rs))
				for i, r := range rs {
					list[i] = summarize(r)
				}
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(list)
			}
			return rulesTable(out, rs)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	return cmd
}

func rulesTable(w io.Writer, rs []*diagnostics.Rule) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tROLE\tSERVICE TYPE\tNAME")
	for _, r := range rs {
		types := strings.Join(r.Match.ServiceType, ",")
		if types == "" {
			types = "any"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Role, types, r.Name)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%s\n", plural(len(rs), "rule"))
	return err
}

func newRulesShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show RULE_ID",
		Short: "Print a built-in rule's YAML",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rs, err := builtinRules()
			if err != nil {
				return err
			}
			for _, r := range rs {
				if r.ID == args[0] {
					fmt.Fprintf(cmd.OutOrStdout(), "# %s\n", r.Source)
					_, err := cmd.OutOrStdout().Write(r.Raw)
					return err
				}
			}
			return usageError{fmt.Errorf("no rule %q (see `stackdoctor rules list`)", args[0])}
		},
	}
}

func newRulesValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate [PATH...]",
		Short: "Validate rule files or directories (default: the built-in rules)",
		Long: "Validate checks rule files against the rule schema: unknown fields, invalid\n" +
			"values, regexes that match everything, duplicate ids. Directories are searched\n" +
			"recursively for *.yaml and *.yml files. Exits with code 2 on any error.",
		Example: "  stackdoctor rules validate\n  stackdoctor rules validate ./my-rules\n  stackdoctor rules validate rules/builtin/redis/aof-corruption.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				rs  []*diagnostics.Rule
				err error
			)
			if len(args) == 0 {
				rs, err = diagnostics.LoadFS(rules.Builtin(), "builtin")
			} else {
				rs, err = diagnostics.LoadPaths(args)
			}
			if err != nil {
				return usageError{fmt.Errorf("rule validation failed:\n%w", err)}
			}
			if len(rs) == 0 {
				return usageError{fmt.Errorf("no rule files (*.yaml, *.yml) found in %s", strings.Join(args, ", "))}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "✓ %s valid\n", plural(len(rs), "rule"))
			return err
		},
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
