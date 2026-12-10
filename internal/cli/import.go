package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

func newTargetImportCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import targets from other tools",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newImportDockerContextsCmd(d))
	return cmd
}

func newImportDockerContextsCmd(d deps) *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "docker-contexts",
		Short: "Save every Docker context as a target",
		Long: "Read the docker CLI's contexts ($DOCKER_CONFIG, default ~/.docker) and save each\n" +
			"as a target named after it. Only files are read; docker is not run and\n" +
			"nothing is contacted.\n\n" +
			"  unix:// contexts (Docker Desktop, Colima, OrbStack…)  → docker-context targets\n" +
			"  ssh://  contexts                                      → ssh targets, which use\n" +
			"          your ssh-agent, keys, ~/.ssh/config and known_hosts like any SSH target\n" +
			"  tcp://, npipe:// and contexts without a docker endpoint are skipped.\n\n" +
			"Existing targets are never overwritten. The built-in \"default\" context is\n" +
			"this machine: use -t local (or no -t) for it.",
		Example: "  stackdoctor target import docker-contexts --dry-run\n  stackdoctor target import docker-contexts",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := d.dockerE()
			if err != nil {
				return err
			}
			contexts, current, errs := connection.ListDockerContexts(env)
			for _, e := range errs {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", e)
			}
			f, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(contexts) == 0 {
				fmt.Fprintln(out, "No Docker contexts found besides \"default\" (this machine: scan it with no -t).")
				return nil
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "CONTEXT\tTARGET\tTYPE\tDESTINATION\tRESULT")
			added := 0
			for _, c := range contexts {
				label := c.Name
				if c.Name == current {
					label += " *"
				}
				t, skip := contextTarget(c)
				if skip == "" {
					if old, ok := f.Find(t.Name); ok {
						if old.Connection == t.Connection {
							skip = "already saved"
						} else {
							skip = "skipped: a different target " + t.Name + " exists; remove or rename it first"
						}
					}
				}
				dest := t.Connection.Host
				if t.Connection.Type == model.ConnDockerContext {
					dest = c.Host
				}
				if skip != "" {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", label, dash(t.Name), dash(string(t.Connection.Type)), dash(dest), skip)
					continue
				}
				if err := f.Add(t); err != nil {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\tskipped: %v\n", label, t.Name, t.Connection.Type, dest, err)
					continue
				}
				added++
				result := "added"
				if dryRun {
					result = "would add"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", label, t.Name, t.Connection.Type, dest, result)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if current != "" {
				fmt.Fprintln(out, "* current context")
			}
			switch {
			case dryRun:
				fmt.Fprintf(out, "\nDry run: %s would be added to %s.\n", plural(added, "target"), path)
				return nil
			case added == 0:
				fmt.Fprintf(out, "\nNothing to add; %s unchanged.\n", path)
				return nil
			}
			if err := f.Save(path); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nAdded %s to %s.\nScan one with: stackdoctor diagnose -t NAME   (list them: stackdoctor target list)\n", plural(added, "target"), path)
			return nil
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be imported without saving")
	return cmd
}

// contextTarget maps a Docker context to a target, or says why it is skipped.
func contextTarget(c connection.DockerContext) (model.Target, string) {
	name := strings.Trim(notName.ReplaceAllString(c.Name, "-"), "-._")
	if model.ValidateName("target", name) != nil {
		return model.Target{}, "skipped: no valid target name can be made from the context name"
	}
	if name == "local" {
		return model.Target{Name: name}, `skipped: "local" is reserved for this machine`
	}
	scheme, _, _ := strings.Cut(c.Host, "://")
	switch scheme {
	case "unix":
		return model.Target{Name: name, Connection: model.ConnectionSpec{Type: model.ConnDockerContext, Context: c.Name}}, ""
	case "ssh":
		if _, _, _, err := connection.ParseSSHSpec(c.Host); err != nil {
			return model.Target{Name: name}, "skipped: " + err.Error()
		}
		return model.Target{Name: name, Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: c.Host}}, ""
	case "":
		return model.Target{Name: name}, "skipped: no docker endpoint"
	default:
		return model.Target{Name: name}, "skipped: " + scheme + ":// endpoints are not supported yet"
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
