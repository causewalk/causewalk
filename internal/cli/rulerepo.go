package cli

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/rulerepo"
)

// communityRules loads the trusted rule repositories that are unchanged and
// clash with nothing. issues explain the ones left out; they are reported as
// gaps on every diagnosed target.
func (d deps) communityRules() ([]*diagnostics.Rule, []string, error) {
	cfg, _, err := d.loadConfig()
	if err != nil {
		return nil, nil, err
	}
	if len(cfg.RuleRepos) == 0 {
		return nil, nil, nil
	}
	taken, err := builtinIDs()
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(cfg.RuleRepos))
	for n := range cfg.RuleRepos {
		names = append(names, n)
	}
	slices.Sort(names)
	var (
		rules  []*diagnostics.Rule
		issues []string
	)
	for _, name := range names {
		rec := cfg.RuleRepos[name]
		repo, err := rulerepo.Read(name, rec.Path)
		switch {
		case err != nil:
			issues = append(issues, fmt.Sprintf("rule repository %s not loaded: %v", name, err))
			continue
		case repo.Digest != rec.Digest:
			issues = append(issues, fmt.Sprintf("rule repository %s not loaded: its rules changed since they were trusted; review them with `causewalk rules trust %s`", name, name))
			continue
		}
		if clash := repo.Clashes(taken); len(clash) > 0 {
			issues = append(issues, fmt.Sprintf("rule repository %s not loaded: rule IDs already in use: %s", name, strings.Join(clash, ", ")))
			continue
		}
		for _, r := range repo.Rules {
			taken[r.ID] = rulerepo.Origin(name)
		}
		rules = append(rules, repo.Rules...)
	}
	return rules, issues, nil
}

// allDiagnostics is the rule engine of a run: built-in rules and detectors
// plus trusted community rules.
func (d deps) allDiagnostics() (*diagnostics.Engine, []string, error) {
	extra, issues, err := d.communityRules()
	if err != nil {
		return nil, nil, err
	}
	e, err := diagnosticsWith(extra)
	return e, issues, err
}

// builtinIDs maps every built-in rule and detector ID to "built-in".
func builtinIDs() (map[string]string, error) {
	e, err := builtinDiagnostics()
	if err != nil {
		return nil, err
	}
	taken := map[string]string{}
	for _, r := range e.Rules() {
		taken[r.ID] = "built-in"
	}
	for _, det := range e.Detectors() {
		taken[det.Info().ID] = "built-in"
	}
	return taken, nil
}

// showRepo prints what the user is asked to trust.
func showRepo(w io.Writer, repo rulerepo.Repo) error {
	fmt.Fprintf(w, "Rule repository %s\n  Path: %s\n", repo.Name, repo.Dir)
	if repo.Commit != "" {
		fmt.Fprintf(w, "  Commit: %s\n", repo.Commit)
	}
	fmt.Fprintf(w, "  %s:\n", plural(len(repo.Rules), "rule"))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range repo.Rules {
		fmt.Fprintf(tw, "    %s\t%s\t%s\n", r.ID, r.Severity, r.Name)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if cmds := repo.Commands(); len(cmds) > 0 {
		fmt.Fprintln(w, "  Commands its suggested steps show (never run by Causewalk; users run them by hand):")
		for _, c := range cmds {
			fmt.Fprintf(w, "    $ %s\n", c)
		}
	}
	_, err := fmt.Fprintln(w, "  Findings of these rules are labelled "+rulerepo.Origin(repo.Name)+".")
	return err
}

// confirmTrust asks on a terminal; elsewhere --yes is required.
func (d deps) confirmTrust(cmd *cobra.Command, yes bool, prompt string) (bool, error) {
	if yes {
		return true, nil
	}
	if d.interactive == nil || !d.interactive() {
		return false, usageError{errors.New("not a terminal: re-run with --yes")}
	}
	return confirm(cmd.InOrStdin(), cmd.OutOrStdout(), prompt)
}

func newRulesAddCmd(d deps) *cobra.Command {
	var (
		name string
		yes  bool
	)
	cmd := &cobra.Command{
		Use:   "add PATH",
		Short: "Trust a community rule repository you cloned",
		Long: "Registers a directory of YAML rules, usually a git clone, with its rules under\n" +
			"rules/. Causewalk never downloads anything: clone or update it yourself.\n\n" +
			"Every rule is validated and shown, with every command its steps suggest, and\n" +
			"the digest of the rule files is recorded. If they change (git pull), the\n" +
			"repository is not loaded until `causewalk rules trust NAME`. Rule IDs that a\n" +
			"built-in rule or another repository already uses are refused.",
		Example: "  git clone https://github.com/acme/causewalk-rules ~/src/acme-rules\n" +
			"  causewalk rules add ~/src/acme-rules --name acme",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if name == "" {
				abs, err := filepath.Abs(args[0])
				if err != nil {
					return err
				}
				name = strings.ToLower(filepath.Base(abs))
			}
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			if _, ok := cfg.RuleRepos[name]; ok {
				return usageError{fmt.Errorf("a rule repository named %s exists; use `causewalk rules trust %s` after updating it, or --name", name, name)}
			}
			repo, err := rulerepo.Read(name, args[0])
			if err != nil {
				return usageError{err}
			}
			taken, err := builtinIDs()
			if err != nil {
				return err
			}
			others, _, err := d.communityRules()
			if err != nil {
				return err
			}
			for _, r := range others {
				taken[r.ID] = r.Origin
			}
			if clash := repo.Clashes(taken); len(clash) > 0 {
				return usageError{fmt.Errorf("rule IDs already in use: %s", strings.Join(clash, ", "))}
			}
			out := cmd.OutOrStdout()
			if err := showRepo(out, repo); err != nil {
				return err
			}
			ok, err := d.confirmTrust(cmd, yes, fmt.Sprintf("Trust these %s? [y/N] ", plural(len(repo.Rules), "rule")))
			if err != nil || !ok {
				if err == nil {
					fmt.Fprintln(out, "Not added.")
				}
				return err
			}
			if cfg.RuleRepos == nil {
				cfg.RuleRepos = map[string]config.TrustedRuleRepo{}
			}
			cfg.RuleRepos[name] = repo.Record(d.now())
			if err := cfg.Save(path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "Added %s with %s. They run in every diagnosis from now on.\n", name, plural(len(repo.Rules), "rule"))
			return err
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "name of the repository (default: the directory name)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "trust without asking")
	return cmd
}

func newRulesTrustCmd(d deps) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "trust NAME",
		Short: "Trust a rule repository again after updating it",
		Long:  "Shows the rules added, removed and changed since the repository was last trusted, and records its new digest.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			rec, ok := cfg.RuleRepos[name]
			if !ok {
				return usageError{fmt.Errorf("no rule repository %s (add it with `causewalk rules add PATH`)", name)}
			}
			repo, err := rulerepo.Read(name, rec.Path)
			if err != nil {
				return usageError{err}
			}
			out := cmd.OutOrStdout()
			if repo.Digest == rec.Digest {
				_, err := fmt.Fprintf(out, "Rule repository %s is unchanged since %s.\n", name, rec.TrustedAt.Format("2006-01-02"))
				return err
			}
			taken, err := builtinIDs()
			if err != nil {
				return err
			}
			others, _, err := d.communityRules()
			if err != nil {
				return err
			}
			for _, r := range others {
				if r.Origin != rulerepo.Origin(name) {
					taken[r.ID] = r.Origin
				}
			}
			if clash := repo.Clashes(taken); len(clash) > 0 {
				return usageError{fmt.Errorf("rule IDs already in use: %s", strings.Join(clash, ", "))}
			}
			if err := showRepo(out, repo); err != nil {
				return err
			}
			ch := repo.Compare(rec)
			fmt.Fprintf(out, "Since %s", rec.TrustedAt.Format("2006-01-02"))
			if rec.Commit != "" && repo.Commit != "" && rec.Commit != repo.Commit {
				fmt.Fprintf(out, " (commit %.12s → %.12s)", rec.Commit, repo.Commit)
			}
			fmt.Fprintln(out, ":")
			for _, l := range []struct {
				label string
				ids   []string
			}{{"added", ch.Added}, {"changed", ch.Changed}, {"removed", ch.Removed}} {
				if len(l.ids) > 0 {
					fmt.Fprintf(out, "  %s: %s\n", l.label, strings.Join(l.ids, ", "))
				}
			}
			if ch.Empty() {
				fmt.Fprintln(out, "  no rule changed (files were renamed or moved)")
			}
			ok, err = d.confirmTrust(cmd, yes, "Trust the repository as it is now? [y/N] ")
			if err != nil || !ok {
				if err == nil {
					fmt.Fprintln(out, "Not trusted; the repository stays unloaded until you trust it.")
				}
				return err
			}
			cfg.RuleRepos[name] = repo.Record(d.now())
			if err := cfg.Save(path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "Trusted %s again.\n", name)
			return err
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "trust without asking")
	return cmd
}

func newRulesRemoveCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "remove NAME",
		Short: "Stop using a rule repository",
		Long:  "Removes the trust record; the directory is left in place.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			if _, ok := cfg.RuleRepos[args[0]]; !ok {
				return usageError{fmt.Errorf("no rule repository %s", args[0])}
			}
			delete(cfg.RuleRepos, args[0])
			if err := cfg.Save(path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Rule repository %s removed; its rules no longer run.\n", args[0])
			return err
		},
	}
}
