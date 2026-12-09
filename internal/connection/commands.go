package connection

import (
	"fmt"
	"strings"
)

// CommandID names an allowlisted command. Commands are fixed argv, never a
// shell string; adding one needs review (AGENTS.md §2.2).
type CommandID string

// Allowlisted commands.
const (
	// CmdDockerDialStdio proxies stdin/stdout to the Docker daemon socket on
	// the target. It is how the Docker CLI itself reaches ssh:// hosts. It is
	// read-only on its own: it only carries the HTTP requests StackDoctor's
	// GET-only Docker client sends. Used when the SSH server refuses socket
	// forwarding (AllowStreamLocalForwarding no).
	CmdDockerDialStdio CommandID = "docker.dial-stdio"
)

var commands = map[CommandID][]string{
	CmdDockerDialStdio: {"docker", "system", "dial-stdio"},
}

// CommandArgv returns the argv for an allowlisted command.
func CommandArgv(id CommandID) ([]string, error) {
	argv, ok := commands[id]
	if !ok {
		return nil, fmt.Errorf("command %q is not allowlisted", id)
	}
	return append([]string(nil), argv...), nil
}

// shellLine quotes argv for the remote shell SSH always runs commands through.
// Every word is single-quoted, so no argument can be interpreted by the shell.
func shellLine(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}
