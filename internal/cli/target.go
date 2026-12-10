package cli

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/config"
	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

func newTargetCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "target",
		Short: "Manage saved targets (remote hosts reached over SSH)",
		Long: "Saved targets live in the user config file ($XDG_CONFIG_HOME/stackdoctor/config.yaml,\n" +
			"default ~/.config/stackdoctor/config.yaml). They hold no secrets: SSH uses your\n" +
			"ssh-agent, keys and known_hosts, and ~/.ssh/config aliases work as with ssh.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newTargetAddCmd(d), newTargetListCmd(d), newTargetRemoveCmd(d), newTargetImportCmd(d))
	return cmd
}

func (d deps) loadConfig() (config.File, string, error) {
	path, err := d.configPath()
	if err != nil {
		return config.File{}, "", err
	}
	f, err := config.Load(path)
	if err != nil {
		return config.File{}, "", usageError{err}
	}
	return f, path, nil
}

func newTargetAddCmd(d deps) *cobra.Command {
	var dest string
	cmd := &cobra.Command{
		Use:   "add NAME --ssh DESTINATION",
		Short: "Save a target",
		Long: "Save an SSH target. DESTINATION is an ~/.ssh/config alias, user@host[:port] or\n" +
			"ssh://user@host[:port]. Nothing is contacted until you scan it.",
		Example: "  stackdoctor target add prod --ssh prod-app\n  stackdoctor target add db1 --ssh deploy@10.0.0.5:2222",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if dest == "" {
				return usageError{fmt.Errorf("--ssh is required")}
			}
			if _, _, _, err := connection.ParseSSHSpec(dest); err != nil {
				return usageError{err}
			}
			f, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			t := model.Target{Name: args[0], Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: dest}}
			if err := f.Add(t); err != nil {
				return usageError{err}
			}
			if err := f.Save(path); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Added target %s (ssh %s) to %s\n", t.Name, dest, path)
			if r := d.resolvedSSH(dest); r != "" {
				fmt.Fprintf(out, "  resolves to %s\n", r)
			}
			fmt.Fprintf(out, "Scan it with: stackdoctor scan -t %s\n", t.Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&dest, "ssh", "", "SSH destination: ~/.ssh/config alias, user@host[:port] or ssh://user@host[:port]")
	return cmd
}

// resolvedSSH shows what ~/.ssh/config makes of a destination, or the error.
func (d deps) resolvedSSH(dest string) string {
	env, err := d.sshEnv()
	if err != nil {
		return ""
	}
	r, err := connection.ResolveSSH(env, dest)
	if err != nil {
		return "error: " + err.Error()
	}
	s := r.String()
	if r.ProxyJump != "" {
		s += " via " + r.ProxyJump
	}
	return s
}

func newTargetListCmd(d deps) *cobra.Command {
	var configFile string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List saved targets and the environments of the workspace file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			ws, err := d.workspace(&collectFlags{configFile: configFile}, configFile != "")
			if err != nil {
				return err
			}
			if len(f.Targets) == 0 {
				fmt.Fprintf(out, "No saved targets in %s.\nAdd one with: stackdoctor target add NAME --ssh DESTINATION\n", path)
			} else {
				tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "NAME\tTYPE\tDESTINATION\tRESOLVES TO")
				for _, t := range f.Targets {
					d.targetRow(tw, t, "")
				}
				if err := tw.Flush(); err != nil {
					return err
				}
				fmt.Fprintf(out, "\nConfig: %s\n", path)
			}
			if ws == nil {
				return nil
			}
			saved := f
			fmt.Fprintf(out, "\nWorkspace %s (%s)\n", ws.Name, ws.Path)
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ENVIRONMENT\tNAME\tTYPE\tDESTINATION\tRESOLVES TO")
			for _, env := range ws.Environments {
				for _, e := range env.Entries {
					t, err := d.resolveRef(e, saved)
					if err != nil {
						fmt.Fprintf(tw, "%s\t%s\t-\t-\t%s\n", env.Name, e.Ref, "error: "+err.Error())
						continue
					}
					d.targetRow(tw, t, env.Name+"\t")
				}
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nScan an environment with: stackdoctor diagnose --env %s\n", ws.Environments[0].Name)
			return nil
		},
	}
	cmd.Flags().StringVar(&configFile, "config", "", "workspace file to list instead of the stackdoctor.yaml found in this directory or above")
	return cmd
}

// targetRow writes one target line; prefix fills leading columns.
func (d deps) targetRow(w io.Writer, t model.Target, prefix string) {
	dest, resolved := t.Connection.Host, "-"
	switch t.Connection.Type {
	case model.ConnSSH:
		if r := d.resolvedSSH(dest); r != "" {
			resolved = r
		}
	case model.ConnDockerContext:
		dest = t.Connection.Context
		if d.dockerE == nil {
			break
		}
		if env, err := d.dockerE(); err == nil {
			if ep, err := connection.ResolveDockerEndpoint(env, dest); err == nil {
				resolved = ep.Host
			} else {
				resolved = "error: " + err.Error()
			}
		}
	case model.ConnLocal:
		dest = "this machine"
	}
	fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\n", prefix, t.Name, t.Connection.Type, dest, resolved)
}

func newTargetRemoveCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:     "remove NAME",
		Aliases: []string{"rm"},
		Short:   "Remove a saved target (known_hosts is left alone)",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			if err := f.Remove(args[0]); err != nil {
				return usageError{err}
			}
			if err := f.Save(path); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed target %s from %s\n", args[0], path)
			return nil
		},
	}
}
