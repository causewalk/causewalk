package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/engine"
	"github.com/causewalk/causewalk/internal/mcp"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/internal/version"
)

func newMCPCmd(d deps) *cobra.Command {
	var configFile string
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve Causewalk to AI agents over MCP (stdio)",
		Long: "Run a Model Context Protocol server on stdin/stdout for AI agents such as\n" +
			"Claude Code or Codex. It offers read-only tools: list_targets, scan_target,\n" +
			"list_services, inspect_service, get_logs, diagnose, get_findings,\n" +
			"get_dependency_graph, list_snapshots and compare_snapshots. No tool runs a\n" +
			"command or changes anything.\n\n" +
			"Agents can only scan targets you configured: \"local\", saved targets\n" +
			"(`causewalk target add`) and the workspace file given with --config or\n" +
			"found in the current directory (parent directories are not searched).\n" +
			"Unknown SSH host keys are refused.\n\n" +
			"Everything a tool returns (service names, configuration, log lines) goes to\n" +
			"the agent and may be sent to its model provider. Secrets are redacted on a\n" +
			"best-effort basis first. See docs/mcp.md.",
		Example: "  claude mcp add causewalk -- causewalk mcp\n  causewalk mcp --config ./causewalk.yaml",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			md, err := d.mcpDeps(configFile)
			if err != nil {
				return err
			}
			rules := 0
			if eng, err := md.engine(nil); err == nil {
				rules = eng.RuleCount()
			}
			return mcp.New(mcp.Options{
				Backend:      md.mcpBackend(configFile),
				Version:      version.Info().Version,
				Now:          d.now,
				RulesChecked: rules,
			}).RunStdio(ctx)
		},
	}
	cmd.Flags().StringVar(&configFile, "config", "", "workspace file (causewalk.yaml) whose targets and environments agents may use; default: causewalk.yaml in the current directory, if any")
	return cmd
}

// mcpDeps fixes the workspace file for an MCP session: --config, or
// causewalk.yaml in the working directory. Unlike the CLI, it never searches
// parent directories: an agent picks target names, so a file planted further
// up must not be able to define them.
func (d deps) mcpDeps(configFile string) (deps, error) {
	md := d
	md.cwd = nil
	if configFile != "" {
		if _, err := os.Stat(configFile); err != nil {
			return md, usageError{fmt.Errorf("--config: %w", err)}
		}
		return md, nil
	}
	if d.cwd == nil {
		return md, nil
	}
	dir, err := d.cwd()
	if err != nil {
		return md, err
	}
	path := filepath.Join(dir, config.WorkspaceFile)
	if _, err := os.Stat(path); err == nil {
		md.cwd = func() (string, error) { return dir, nil }
	}
	return md, nil
}

// mcpBackend implements the MCP server's backend with the same resolution,
// engine and snapshot store as the CLI, restricted to configured targets.
func (d deps) mcpBackend(configFile string) mcp.Backend {
	base := defaultCollectFlags()
	base.configFile = configFile
	flags := func(sel mcp.Selection) (collectFlags, error) {
		f := base
		f.env, f.since = sel.Env, sel.Since
		if f.since <= 0 {
			f.since = engine.DefaultWindow
		}
		if len(sel.Targets) > 0 {
			allowed, err := d.mcpTargetNames(&f)
			if err != nil {
				return f, err
			}
			for _, t := range sel.Targets {
				if !allowed[t] {
					return f, fmt.Errorf("unknown target %q: use a name from list_targets (agents cannot add hosts)", t)
				}
			}
			f.targets = sel.Targets
		}
		return f, nil
	}
	run := func(ctx context.Context, sel mcp.Selection, weak bool) (model.Report, error) {
		f, err := flags(sel)
		if err != nil {
			return model.Report{}, err
		}
		eng, req, cleanup, err := d.prepare(&f)
		if err != nil {
			return model.Report{}, err
		}
		defer cleanup()
		if weak {
			req.WeakEdges = true
			return eng.Graph(ctx, req)
		}
		req.Config = true // inspect_service shows configuration (secrets masked)
		return eng.Diagnose(ctx, req)
	}
	return mcp.Backend{
		Targets: func(context.Context) (mcp.TargetList, error) {
			f := base
			return d.mcpTargets(&f)
		},
		Diagnose: func(ctx context.Context, sel mcp.Selection) (model.Report, error) { return run(ctx, sel, false) },
		Graph:    func(ctx context.Context, sel mcp.Selection) (model.Report, error) { return run(ctx, sel, true) },
		Snapshots: func() ([]mcp.SnapshotInfo, error) {
			st, err := d.store()
			if err != nil {
				return nil, err
			}
			entries, err := st.List()
			if err != nil {
				return nil, err
			}
			out := make([]mcp.SnapshotInfo, 0, len(entries))
			for _, e := range entries {
				name := e.Name
				if e.Workspace != "" {
					name = e.Workspace + "/" + e.Name
				}
				r := e.Snapshot.Report
				info := mcp.SnapshotInfo{Name: name, CreatedAt: e.Snapshot.CreatedAt, Targets: r.Targets, Services: len(r.Services), Findings: len(r.Findings)}
				if e.Err != nil {
					info.Error = e.Err.Error()
				}
				out = append(out, info)
			}
			return out, nil
		},
		Compare: func(ctx context.Context, from, to string) (model.Diff, error) {
			f := base
			diff, unreachable, err := d.compare(ctx, &f, from, to)
			if err == nil && unreachable {
				err = errors.New("the live scan could not connect to any of the snapshot's targets")
			}
			return diff, err
		},
	}
}

// mcpTargetNames are the names an agent may pass as targets.
func (d deps) mcpTargetNames(f *collectFlags) (map[string]bool, error) {
	list, err := d.mcpTargets(f)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, t := range list.Targets {
		names[t.Name] = true
	}
	return names, nil
}

func (d deps) mcpTargets(f *collectFlags) (mcp.TargetList, error) {
	out := mcp.TargetList{Targets: []mcp.TargetInfo{{Name: "local", Type: "local", Source: "builtin",
		Destination: "this machine (its active Docker context)"}}}
	seen := map[string]bool{"local": true}
	add := func(t model.Target, source string) {
		if seen[t.Name] {
			return
		}
		seen[t.Name] = true
		dest := t.Connection.Host
		if t.Connection.Type == model.ConnDockerContext {
			dest = t.Connection.Context
		}
		out.Targets = append(out.Targets, mcp.TargetInfo{Name: t.Name, Type: string(t.Connection.Type), Destination: dest, Source: source})
	}
	ws, err := d.workspace(f, false)
	if err != nil {
		return out, err
	}
	if ws != nil {
		out.Workspace, out.WorkspaceFile = ws.Name, ws.Path
		for _, env := range ws.Environments {
			info := mcp.EnvironmentInfo{Name: env.Name, Targets: []string{}}
			for _, e := range env.Entries {
				if e.Target != nil {
					add(*e.Target, "workspace")
					info.Targets = append(info.Targets, e.Target.Name)
				} else {
					info.Targets = append(info.Targets, e.Ref)
				}
			}
			out.Environments = append(out.Environments, info)
		}
	}
	saved, err := d.savedTargets()
	if err != nil {
		return out, err
	}
	for _, t := range saved.Targets {
		add(t, "saved")
	}
	slices.SortStableFunc(out.Targets[1:], func(a, b mcp.TargetInfo) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
