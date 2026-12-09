package cli

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/config"
	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// resolveTargets turns flags into targets:
//   - no -t: this machine, through --context or the active Docker context. If
//     that context points at ssh://, it becomes an SSH target, so Docker
//     contexts for remote hosts work as they do with the docker CLI.
//   - -t local: this machine.
//   - -t NAME: a target saved with `stackdoctor target add`.
//   - anything else: an SSH destination (~/.ssh/config alias or user@host[:port]).
func (d deps) resolveTargets(f *collectFlags) ([]model.Target, error) {
	if len(f.targets) == 0 {
		t := model.Target{Name: "local", Connection: model.ConnectionSpec{Type: model.ConnLocal}}
		if f.contextArg != "" {
			t.Connection = model.ConnectionSpec{Type: model.ConnDockerContext, Context: f.contextArg}
		}
		if env, err := d.dockerE(); err == nil {
			if ep, err := connection.ResolveDockerEndpoint(env, f.contextArg); err == nil && strings.HasPrefix(ep.Host, "ssh://") {
				return []model.Target{adhocSSH(ep.Host)}, nil
			}
		}
		return []model.Target{t}, nil
	}

	var saved config.File
	if path, err := d.configPath(); err == nil {
		saved, err = config.Load(path)
		if err != nil {
			return nil, usageError{err}
		}
	}
	var out []model.Target
	seen := map[string]bool{}
	for _, arg := range f.targets {
		var t model.Target
		switch st, ok := saved.Find(arg); {
		case arg == "local":
			t = model.Target{Name: "local", Connection: model.ConnectionSpec{Type: model.ConnLocal}}
		case ok:
			t = st
		default:
			if _, _, _, err := splitDest(arg); err != nil {
				return nil, usageError{fmt.Errorf("-t %s: not a saved target and %w", arg, err)}
			}
			t = adhocSSH(arg)
		}
		if seen[t.Name] {
			return nil, usageError{fmt.Errorf("target %s given twice", t.Name)}
		}
		seen[t.Name] = true
		out = append(out, t)
	}
	return out, nil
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
