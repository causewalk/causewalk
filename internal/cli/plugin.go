package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/plugin"
)

func newPluginCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugin",
		Short: "List, trust and untrust external plugins",
		Long: "Plugins add checks for technologies Causewalk does not know. A plugin is a\n" +
			"directory in the plugins folder next to the user config (~/.config/causewalk/plugins/NAME/)\n" +
			"with a plugin.yaml and an executable. Nothing runs until you trust it:\n" +
			"`causewalk plugin trust NAME` records the SHA-256 of both files, and a plugin whose\n" +
			"files changed is not run again until you trust it again.\n\n" +
			"A plugin runs on this machine with your privileges; Causewalk cannot sandbox it.\n" +
			"What it may do on targets is limited to what plugin.yaml declares, all read-only:\n" +
			"allowlisted commands and TCP connections to declared ports. See docs/plugins.md.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newPluginListCmd(d), newPluginTrustCmd(d), newPluginUntrustCmd(d))
	return cmd
}

type pluginRow struct {
	Name         string   `json:"name"`
	Version      string   `json:"version,omitempty"`
	Status       string   `json:"status"`
	Reason       string   `json:"reason,omitempty"`
	Dir          string   `json:"dir"`
	Description  string   `json:"description,omitempty"`
	Commands     []string `json:"commands,omitempty"`
	DialPorts    []int    `json:"dial_ports,omitempty"`
	Observations []string `json:"observations,omitempty"`
}

func newPluginListCmd(d deps) *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List installed plugins and whether they are trusted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output != "text" && output != "json" {
				return usageError{fmt.Errorf("invalid --output %q (want text or json)", output)}
			}
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			dir := config.PluginsDir(path)
			ins, err := plugin.Scan(dir, cfg.Plugins)
			if err != nil {
				return err
			}
			rows := make([]pluginRow, len(ins))
			for i, in := range ins {
				m := in.Manifest
				rows[i] = pluginRow{Name: in.Name, Version: m.Version, Status: string(in.Status), Reason: in.Reason, Dir: in.Dir,
					Description: m.Description, Commands: m.Commands, DialPorts: m.DialPorts, Observations: m.Observations}
			}
			out := cmd.OutOrStdout()
			if output == "json" {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{"dir": dir, "plugins": rows})
			}
			if len(rows) == 0 {
				_, err := fmt.Fprintf(out, "No plugins installed in %s.\n", dir)
				return err
			}
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tVERSION\tSTATUS\tDESCRIPTION")
			for _, r := range rows {
				desc := r.Description
				if r.Status != string(plugin.StatusTrusted) {
					desc = r.Reason
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, r.Version, r.Status, desc)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "\nPlugins directory: %s\n", dir)
			return err
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "text", "output format: text or json")
	return cmd
}

func newPluginTrustCmd(d deps) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "trust NAME",
		Short: "Allow a plugin to run, as its files are now",
		Long: "Shows what the plugin declares it may do and records the SHA-256 of its\n" +
			"plugin.yaml and executable. The plugin is not run. If either file changes later,\n" +
			"the plugin stops running until you trust it again. Asks for confirmation on a\n" +
			"terminal; elsewhere --yes is required.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			in, err := plugin.Find(config.PluginsDir(path), args[0], cfg.Plugins)
			if err != nil {
				return usageError{err}
			}
			rec, err := in.Trust(d.now())
			if err != nil {
				return usageError{err}
			}
			out := cmd.OutOrStdout()
			m := in.Manifest
			fmt.Fprintf(out, "Plugin %s %s\n", m.Name, m.Version)
			if m.Description != "" {
				fmt.Fprintf(out, "  %s\n", m.Description)
			}
			fmt.Fprintf(out, "  Directory: %s\n", in.Dir)
			fmt.Fprintln(out, "  It may:")
			for _, c := range m.Capabilities() {
				fmt.Fprintf(out, "    - %s\n", c)
			}
			fmt.Fprintln(out, "  Files:")
			for _, f := range []string{plugin.ManifestFile, m.Executable} {
				fmt.Fprintf(out, "    %s  sha256:%s\n", f, in.Digests[f])
			}
			fmt.Fprintln(out, "  It runs on this machine with your privileges. Trust only plugins whose source you trust.")
			if in.Status == plugin.StatusTrusted {
				fmt.Fprintln(out, "Already trusted as it is.")
				return nil
			}
			if !yes {
				interactive := d.interactive != nil && d.interactive()
				if !interactive {
					return usageError{errors.New("not a terminal: re-run with --yes to trust the plugin")}
				}
				ok, err := confirm(cmd.InOrStdin(), out, fmt.Sprintf("Trust plugin %s? [y/N] ", m.Name))
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(out, "Not trusted.")
					return nil
				}
			}
			if cfg.Plugins == nil {
				cfg.Plugins = map[string]config.TrustedPlugin{}
			}
			cfg.Plugins[m.Name] = rec
			if err := cfg.Save(path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "Trusted %s. It runs on every scan of a target from now on (limit it with `providers:` in causewalk.yaml).\n", m.Name)
			return err
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "trust without asking")
	return cmd
}

func confirm(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes", nil
}

func newPluginUntrustCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use:   "untrust NAME",
		Short: "Stop a plugin from running",
		Long:  "Removes the trust record; the plugin's files are left in place.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := d.loadConfig()
			if err != nil {
				return err
			}
			if _, ok := cfg.Plugins[args[0]]; !ok {
				return usageError{fmt.Errorf("plugin %s is not trusted", args[0])}
			}
			delete(cfg.Plugins, args[0])
			if err := cfg.Save(path); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Plugin %s is no longer trusted and will not run.\n", args[0])
			return err
		},
	}
}
