package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/plugin"
	"github.com/causewalk/causewalk/internal/providers/docker"
	"github.com/causewalk/causewalk/internal/providers/endpoint"
	"github.com/causewalk/causewalk/internal/providers/kubernetes"
	"github.com/causewalk/causewalk/internal/providers/linux"
	"github.com/causewalk/causewalk/internal/providers/postgres"
	"github.com/causewalk/causewalk/internal/providers/redis"
	"github.com/causewalk/causewalk/rules"
)

// builtinDiagnostics loads the embedded rules and the providers' Go detectors.
// Both are checked in CI, so an error here means a broken build (exit 4).
func builtinDiagnostics() (*diagnostics.Engine, error) { return diagnosticsWith(nil) }

// BuiltinDiagnostics is builtinDiagnostics for tools/docsite, which generates
// the documentation site's rule catalogue from it.
func BuiltinDiagnostics() (*diagnostics.Engine, error) { return builtinDiagnostics() }

// diagnosticsWith is builtinDiagnostics plus extra rules (trusted community
// repositories, already checked not to clash with built-in IDs).
func diagnosticsWith(extra []*diagnostics.Rule) (*diagnostics.Engine, error) {
	rs, err := diagnostics.LoadFS(rules.Builtin(), "builtin")
	if err != nil {
		return nil, fmt.Errorf("built-in rules are invalid: %w", err)
	}
	return diagnostics.New(slices.Concat(rs, extra), builtinDetectors()...)
}

func builtinDetectors() []diagnostics.Detector {
	return slices.Concat(docker.Detectors(), linux.Detectors(), postgres.Detectors(), redis.Detectors(), endpoint.Detectors(), kubernetes.Detectors(), plugin.Detectors())
}

func newRulesCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List, show and validate diagnostic rules; add community rule repositories",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newRulesListCmd(d), newRulesShowCmd(d), newRulesValidateCmd(),
		newRulesAddCmd(d), newRulesTrustCmd(d), newRulesRemoveCmd(d))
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
	Origin      string   `json:"origin,omitempty"`
}

// summaries lists rules and detectors together, sorted by id.
func summaries(e *diagnostics.Engine) []ruleSummary {
	var list []ruleSummary
	for _, r := range e.Rules() {
		list = append(list, ruleSummary{
			ID: r.ID, Name: r.Name, Severity: string(r.Severity), Confidence: string(r.Confidence),
			Role: string(r.Role), ServiceType: r.Match.ServiceType, Tags: r.Tags, Source: r.Source, Origin: r.Origin,
		})
	}
	for _, d := range e.Detectors() {
		i := d.Info()
		list = append(list, ruleSummary{
			ID: i.ID, Name: i.Name, Severity: string(i.Severity), Confidence: string(i.Confidence),
			Role: string(i.Role), ServiceType: i.ServiceType, Tags: i.Tags, Source: i.Source,
		})
	}
	sort.Slice(list, func(a, b int) bool { return list[a].ID < list[b].ID })
	return list
}

func newRulesListCmd(d deps) *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List diagnostic rules and detectors: built-in and from trusted repositories",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output != "text" && output != "json" {
				return usageError{fmt.Errorf("invalid --output %q (want text or json)", output)}
			}
			e, issues, err := d.allDiagnostics()
			if err != nil {
				return err
			}
			list := summaries(e)
			out := cmd.OutOrStdout()
			if output == "json" {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(list)
			}
			if err := rulesTable(out, list); err != nil {
				return err
			}
			for _, issue := range issues {
				if _, err := fmt.Fprintf(out, "! %s\n", issue); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	return cmd
}

func rulesTable(w io.Writer, list []ruleSummary) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tROLE\tSERVICE TYPE\tNAME")
	for _, r := range list {
		types := strings.Join(r.ServiceType, ",")
		if types == "" {
			types = "any"
		}
		name := r.Name
		switch {
		case r.Origin != "":
			name += " (" + r.Origin + ")"
		case strings.HasPrefix(r.Source, "builtin:go/"):
			name += " (Go detector)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Role, types, name)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%s\n", plural(len(list), "rule"))
	return err
}

func newRulesShowCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "show RULE_ID",
		Short: "Print a rule's YAML (or a Go detector's description)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, _, err := d.allDiagnostics()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, r := range e.Rules() {
				if r.ID == args[0] {
					fmt.Fprintf(out, "# %s\n", r.Source)
					_, err := out.Write(r.Raw)
					return err
				}
			}
			for _, d := range e.Detectors() {
				if i := d.Info(); i.ID == args[0] {
					_, err := fmt.Fprintf(out, "# %s\nid: %s\nname: %s\ndescription: %s\nseverity: %s\nconfidence: %s\nrole: %s\n",
						i.Source, i.ID, i.Name, i.Description, i.Severity, i.Confidence, i.Role)
					return err
				}
			}
			return usageError{fmt.Errorf("no rule %q (see `causewalk rules list`)", args[0])}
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
		Example: "  causewalk rules validate\n  causewalk rules validate ./my-rules\n  causewalk rules validate rules/builtin/redis/aof-corruption.yaml",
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
