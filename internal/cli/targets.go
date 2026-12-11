package cli

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/causewalk/causewalk/internal/config"
	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/model"
)

// scope is where the targets of a run came from.
type scope struct {
	workspace, env string
	// settings from the workspace file, when one was used.
	settings *model.Settings
}

// resolveTargets turns flags into targets:
//   - --env NAME: every target of that environment in causewalk.yaml.
//   - no -t: this machine, through --context or the active Docker context. If
//     that context points at ssh://, it becomes an SSH target, so Docker
//     contexts for remote hosts work as they do with the docker CLI.
//   - -t local: this machine.
//   - -t NAME: a target defined in causewalk.yaml, or saved with
//     `causewalk target add`.
//   - anything else: an SSH destination (~/.ssh/config alias or user@host[:port]).
//
// A workspace file is only read when --env or -t asks for it: a file found
// in a parent directory never makes Causewalk connect anywhere by itself.
func (d deps) resolveTargets(f *collectFlags) ([]model.Target, scope, error) {
	if len(f.preset) > 0 {
		return f.preset, f.presetScope, nil
	}
	if f.env != "" {
		if len(f.targets) > 0 || f.contextArg != "" {
			return nil, scope{}, usageError{errors.New("use either --env or -t/--context, not both")}
		}
		ws, err := d.workspace(f, true)
		if err != nil {
			return nil, scope{}, err
		}
		env, ok := ws.Env(f.env)
		if !ok {
			return nil, scope{}, usageError{fmt.Errorf("no environment %q in %s (defined: %s)", f.env, ws.Path, strings.Join(ws.EnvNames(), ", "))}
		}
		saved, err := d.savedTargets()
		if err != nil {
			return nil, scope{}, err
		}
		var out []model.Target
		seen := map[string]bool{}
		for _, e := range env.Entries {
			t, err := d.resolveRef(e, saved)
			if err != nil {
				return nil, scope{}, usageError{fmt.Errorf("%s:%d: %w", ws.Path, e.Line, err)}
			}
			t = d.sshContext(t)
			t.Environment = env.Name
			if seen[t.Name] {
				return nil, scope{}, usageError{fmt.Errorf("%s:%d: target %s appears twice in environment %s", ws.Path, e.Line, t.Name, env.Name)}
			}
			seen[t.Name] = true
			out = append(out, t)
		}
		settings := ws.Settings
		return out, scope{workspace: ws.Name, env: env.Name, settings: &settings}, nil
	}

	if len(f.targets) == 0 {
		if f.configFile != "" {
			return nil, scope{}, usageError{errors.New("--config selects a workspace file: use it with --env or -t")}
		}
		saved, err := d.savedTargets()
		if err != nil {
			return nil, scope{}, err
		}
		// This machine, with the services and logins configured for it.
		t := saved.LocalTarget()
		if f.contextArg != "" {
			t.Connection = model.ConnectionSpec{Type: model.ConnDockerContext, Context: f.contextArg}
		}
		if env, err := d.dockerE(); err == nil {
			if ep, err := connection.ResolveDockerEndpoint(env, f.contextArg); err == nil && strings.HasPrefix(ep.Host, "ssh://") {
				t := adhocSSH(ep.Host)
				// Name it after the context, so reports and snapshots say "prod", not the host.
				if n := strings.Trim(notName.ReplaceAllString(ep.Context, "-"), "-._"); n != "" && n != "local" &&
					model.ValidateName("target", n) == nil {
					t.Name = n
				}
				return []model.Target{t}, scope{}, nil
			}
		}
		return []model.Target{t}, scope{}, nil
	}

	ws, err := d.workspace(f, false)
	if err != nil {
		return nil, scope{}, err
	}
	saved, err := d.savedTargets()
	if err != nil {
		return nil, scope{}, err
	}
	var out []model.Target
	var sc scope
	seen := map[string]bool{}
	for _, arg := range f.targets {
		t, fromWS, err := resolveName(arg, ws, saved)
		if err != nil {
			return nil, scope{}, err
		}
		t = d.sshContext(t)
		if fromWS {
			settings := ws.Settings
			sc = scope{workspace: ws.Name, settings: &settings}
		}
		if seen[t.Name] {
			return nil, scope{}, usageError{fmt.Errorf("target %s given twice", t.Name)}
		}
		seen[t.Name] = true
		out = append(out, t)
	}
	return out, sc, nil
}

// resolveName resolves one -t argument. Workspace definitions win over saved
// targets; a name defined differently in two environments is ambiguous.
func resolveName(arg string, ws *config.Workspace, saved config.File) (model.Target, bool, error) {
	if arg == config.LocalName {
		return saved.LocalTarget(), false, nil
	}
	if ws != nil {
		var found []model.Target
		for _, env := range ws.Environments {
			for _, e := range env.Entries {
				if e.Target != nil && e.Target.Name == arg {
					found = append(found, *e.Target)
				}
			}
		}
		if len(found) > 0 {
			for _, t := range found[1:] {
				if t.Connection != found[0].Connection {
					return model.Target{}, false, usageError{fmt.Errorf("-t %s: defined differently in several environments of %s; use --env", arg, ws.Path)}
				}
			}
			t := found[0]
			t.Environment = ""
			return t, true, nil
		}
	}
	if st, ok := saved.Find(arg); ok {
		return st, false, nil
	}
	if _, _, _, err := splitDest(arg); err != nil {
		return model.Target{}, false, usageError{fmt.Errorf("-t %s: not a saved target and %w", arg, err)}
	}
	return adhocSSH(arg), false, nil
}

// resolveRef turns a workspace entry into a target; references resolve like -t.
func (d deps) resolveRef(e config.Entry, saved config.File) (model.Target, error) {
	if e.Target != nil {
		return *e.Target, nil
	}
	t, _, err := resolveName(e.Ref, nil, saved)
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			return t, ue.err
		}
	}
	return t, err
}

// workspace loads --config, or causewalk.yaml found from the working
// directory up. With required false, no file is not an error (nil).
func (d deps) workspace(f *collectFlags, required bool) (*config.Workspace, error) {
	path := f.configFile
	if path == "" && d.cwd != nil {
		dir, err := d.cwd()
		if err != nil {
			return nil, err
		}
		if path, err = config.FindWorkspace(dir); err != nil {
			return nil, err
		}
	}
	if path == "" {
		if required {
			return nil, usageError{fmt.Errorf("--env needs a %s: none found in this directory or above; create one (see docs/config.md) or pass --config", config.WorkspaceFile)}
		}
		return nil, nil
	}
	ws, err := config.LoadWorkspace(path)
	if err != nil {
		return nil, usageError{err}
	}
	return &ws, nil
}

func (d deps) savedTargets() (config.File, error) {
	path, err := d.configPath()
	if err != nil {
		return config.File{}, nil //nolint:nilerr // no home directory: no saved targets
	}
	saved, err := config.Load(path)
	if err != nil {
		return config.File{}, usageError{err}
	}
	return saved, nil
}

func needsSSH(ts []model.Target) bool {
	for _, t := range ts {
		if t.Connection.Type == model.ConnSSH {
			return true
		}
	}
	return false
}

// splitDest validates an SSH destination without reading ~/.ssh/config.
func splitDest(spec string) (user, host string, port int, err error) {
	return connection.ParseSSHSpec(spec)
}

var notName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// sshContext turns a docker-context target whose context points at ssh://
// into an SSH target with the same name: Causewalk reaches the remote Docker
// through its own SSH connection (known_hosts verified), as it does for --context.
// Anything that cannot be resolved is left for the scan to report.
func (d deps) sshContext(t model.Target) model.Target {
	if t.Connection.Type != model.ConnDockerContext || d.dockerE == nil {
		return t
	}
	env, err := d.dockerE()
	if err != nil {
		return t
	}
	ep, err := connection.ResolveDockerEndpoint(env, t.Connection.Context)
	if err != nil || !strings.HasPrefix(ep.Host, "ssh://") {
		return t
	}
	t.Connection = model.ConnectionSpec{Type: model.ConnSSH, Host: ep.Host}
	return t
}

// adhocSSH makes a target for an SSH destination; its name is the host part.
func adhocSSH(spec string) model.Target {
	name := spec
	if _, host, _, err := splitDest(spec); err == nil {
		name = host
	}
	name = strings.Trim(notName.ReplaceAllString(name, "-"), "-._")
	if name == "" || model.ValidateName("target", name) != nil {
		name = "ssh-target"
	}
	return model.Target{Name: name, Connection: model.ConnectionSpec{Type: model.ConnSSH, Host: spec}}
}
