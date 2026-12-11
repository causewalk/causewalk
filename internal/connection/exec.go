package connection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/crypto/ssh"
)

// localeEnv makes tool output parseable regardless of the target's language.
const localeEnv = "LC_ALL=C"

// Run implements Executor on the local machine: argv is executed directly,
// without a shell, with LC_ALL=C.
func (l *Local) Run(ctx context.Context, id CommandID, args ...string) (Result, error) {
	argv, err := CommandArgv(id, args...)
	if err != nil {
		return Result{}, err
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", argv[0], ErrCommandNotFound)
	}
	cmd := exec.CommandContext(ctx, path, argv[1:]...) //nolint:gosec // argv comes from the allowlist
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), localeEnv}
	if commands[id].kubeEnv {
		cmd.Env = append(cmd.Env, kubeEnvironment(os.Environ())...)
	}
	stdout := &cappedWriter{max: outputCap(id)}
	stderr := &cappedWriter{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	res := Result{Stdout: stdout.buf, Stderr: stderr.buf, Truncated: stdout.truncated}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ctx.Err() == nil:
		res.ExitCode = ee.ExitCode()
	case ctx.Err() != nil:
		return res, fmt.Errorf("%s: %w", argv[0], ctx.Err())
	default:
		return res, fmt.Errorf("%s: %w", argv[0], err)
	}
	return res, nil
}

// Run implements Executor over SSH. The remote shell receives a fully quoted
// argv prefixed with `env LC_ALL=C`. Exit status 127 means the program is
// missing.
func (s *SSH) Run(ctx context.Context, id CommandID, args ...string) (Result, error) {
	argv, err := CommandArgv(id, args...)
	if err != nil {
		return Result{}, err
	}
	sess, err := s.client.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("open session: %w", err)
	}
	defer func() { _ = sess.Close() }()
	stdout := &cappedWriter{max: outputCap(id)}
	stderr := &cappedWriter{max: 64 << 10}
	sess.Stdout, sess.Stderr = stdout, stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(shellLine(append([]string{"env", localeEnv}, argv...))) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Close()
		<-done
		return Result{}, fmt.Errorf("%s: %w", argv[0], ctx.Err())
	}
	res := Result{Stdout: stdout.buf, Stderr: stderr.buf, Truncated: stdout.truncated}
	var ee *ssh.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitStatus()
		if res.ExitCode == 127 {
			return res, fmt.Errorf("%s: %w", argv[0], ErrCommandNotFound)
		}
	default:
		return res, fmt.Errorf("%s: %w", argv[0], err)
	}
	return res, nil
}
