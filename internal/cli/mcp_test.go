package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/mcp"
	"github.com/causewalk/causewalk/internal/model"
)

// mcpWorkspaceDeps is workspaceDeps with a saved SSH target "db1".
func mcpWorkspaceDeps(t *testing.T, host string) (deps, string) {
	t.Helper()
	d, wsPath := workspaceDeps(t, host, shopWorkspace)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	var f config.File
	if err := f.Add(model.Target{Name: "db1", Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: "deploy@db1.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.Save(cfg); err != nil {
		t.Fatal(err)
	}
	d.configPath = func() (string, error) { return cfg, nil }
	return d, wsPath
}

func names(ts []mcp.TargetInfo) string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Name+":"+t.Source)
	}
	return strings.Join(out, ",")
}

func TestMCPWorkspaceNotSearchedUpwards(t *testing.T) {
	t.Parallel()
	// The workspace file sits in a parent of the working directory: the CLI
	// finds it, the MCP server must not.
	d, _ := mcpWorkspaceDeps(t, aofStack(t).Host())
	md, err := d.mcpDeps("")
	if err != nil {
		t.Fatal(err)
	}
	b := md.mcpBackend("")
	list, err := b.Targets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := names(list.Targets); got != "local:builtin,db1:saved" || list.WorkspaceFile != "" {
		t.Errorf("targets = %s, workspace %q; want local and the saved target only", got, list.WorkspaceFile)
	}
	if _, err := b.Diagnose(context.Background(), mcp.Selection{Targets: []string{"app"}}); err == nil || !strings.Contains(err.Error(), "unknown target") {
		t.Errorf("target from a parent workspace file: err = %v, want unknown target", err)
	}
	if _, err := b.Diagnose(context.Background(), mcp.Selection{Env: "staging"}); err == nil {
		t.Error("env from a parent workspace file: want an error")
	}
}

func TestMCPRefusesUnconfiguredHosts(t *testing.T) {
	t.Parallel()
	d, ws := mcpWorkspaceDeps(t, aofStack(t).Host())
	md, err := d.mcpDeps(ws)
	if err != nil {
		t.Fatal(err)
	}
	b := md.mcpBackend(ws)
	for _, target := range []string{"deploy@203.0.113.7", "ssh://root@evil.example", "db1.example", "../app"} {
		_, err := b.Diagnose(context.Background(), mcp.Selection{Targets: []string{target}})
		if err == nil || !strings.Contains(err.Error(), "unknown target") {
			t.Errorf("target %q: err = %v, want unknown target", target, err)
		}
	}
}

func TestMCPWithWorkspace(t *testing.T) {
	t.Parallel()
	d, ws := mcpWorkspaceDeps(t, aofStack(t).Host())
	md, err := d.mcpDeps(ws)
	if err != nil {
		t.Fatal(err)
	}
	b := md.mcpBackend(ws)
	list, err := b.Targets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := names(list.Targets); got != "local:builtin,app:workspace,broken:workspace,db1:saved,gone:workspace" {
		t.Errorf("targets = %s", got)
	}
	if list.Workspace != "shop" || len(list.Environments) != 2 || list.Environments[0].Name != "staging" {
		t.Errorf("workspace = %q envs = %+v", list.Workspace, list.Environments)
	}

	// End to end over MCP: diagnose the staging environment.
	s := mcp.New(mcp.Options{Backend: b, Version: "test", Now: d.now})
	st, ct := sdk.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := s.SDK().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close(); _ = ss.Wait() }()
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "diagnose", Arguments: map[string]any{"env": "staging"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	if res.IsError {
		t.Fatal(text)
	}
	var out mcp.DiagnoseOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Environment != "staging" || len(out.RootCauses) == 0 || out.RootCauses[0].RuleID != "redis.aof-corruption" {
		t.Errorf("diagnose = env %q roots %+v", out.Environment, out.RootCauses)
	}
	if len(out.Errors) != 1 || out.Errors[0].Target != "broken" {
		t.Errorf("errors = %+v, want the unreachable target reported", out.Errors)
	}
}

type mcpCall struct {
	tool string
	args map[string]any
}

// mcpCalls runs tools over an in-memory MCP session and returns each response text.
func mcpCalls(t *testing.T, b mcp.Backend, calls []mcpCall) []string {
	t.Helper()
	s := mcp.New(mcp.Options{Backend: b, Version: "test"})
	st, ct := sdk.NewInMemoryTransports()
	ctx := context.Background()
	ss, err := s.SDK().Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close(); _ = ss.Wait() }()
	var out []string
	for _, c := range calls {
		res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: c.tool, Arguments: c.args})
		if err != nil {
			t.Fatalf("%s: %v", c.tool, err)
		}
		text := res.Content[0].(*sdk.TextContent).Text
		if res.IsError {
			t.Fatalf("%s %v: %s", c.tool, c.args, text)
		}
		out = append(out, text)
	}
	return out
}
