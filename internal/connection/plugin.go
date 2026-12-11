package connection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// PluginSpec is a trusted plugin to start: its directory, the executable in
// it and the SHA-256 the user trusted for each file that must not change
// (path relative to Dir → hex digest).
type PluginSpec struct {
	Dir        string
	Executable string
	Digests    map[string]string
}

// PluginProcess is a running plugin. Stdin and Stdout carry the protocol.
type PluginProcess struct {
	Stdin  io.WriteCloser
	Stdout io.Reader

	cmd    *exec.Cmd
	stderr *cappedWriter
	once   sync.Once
	err    error
}

// ErrPluginChanged means a plugin file no longer has the trusted digest.
var ErrPluginChanged = errors.New("plugin changed since it was trusted")

// FileSHA256 is the hex SHA-256 of a file's content.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // path is a plugin file the user installed
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CheckPluginPerms refuses a plugin directory or file that someone other than
// the owner may write: whoever can replace it between our hash check and exec
// could run code as the user. On Windows the mode bits say nothing; skipped.
func CheckPluginPerms(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (chmod go-w %s)", path, path)
	}
	return nil
}

// StartPlugin verifies a plugin's files and starts its executable without a
// shell, in its directory, with only PATH, HOME and LC_ALL=C in the
// environment. The process is killed when ctx ends.
func StartPlugin(ctx context.Context, spec PluginSpec) (*PluginProcess, error) {
	if filepath.Base(spec.Executable) != spec.Executable || spec.Executable == "" || spec.Executable == "." || spec.Executable == ".." {
		return nil, fmt.Errorf("plugin executable %q must be a file name in the plugin directory", spec.Executable)
	}
	if err := CheckPluginPerms(spec.Dir); err != nil {
		return nil, err
	}
	if _, ok := spec.Digests[spec.Executable]; !ok {
		return nil, fmt.Errorf("no trusted digest for %s", spec.Executable)
	}
	for name, want := range spec.Digests {
		path := filepath.Join(spec.Dir, name)
		if err := CheckPluginPerms(path); err != nil {
			return nil, err
		}
		got, err := FileSHA256(path)
		if err != nil {
			return nil, err
		}
		if got != want {
			return nil, fmt.Errorf("%s: %w", name, ErrPluginChanged)
		}
	}
	path, err := filepath.Abs(filepath.Join(spec.Dir, spec.Executable))
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path) //nolint:gosec // a plugin the user trusted, verified by digest
	cmd.Dir = spec.Dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), localeEnv}
	cmd.WaitDelay = 2 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	p := &PluginProcess{Stdin: stdin, Stdout: stdout, cmd: cmd, stderr: &cappedWriter{max: 64 << 10}}
	cmd.Stderr = p.stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start plugin: %w", err)
	}
	return p, nil
}

// Stop closes stdin, waits up to grace for the plugin to exit and kills it
// otherwise. It returns the process error, if any, and is safe to call twice.
func (p *PluginProcess) Stop(grace time.Duration) error {
	p.once.Do(func() {
		_ = p.Stdin.Close()
		done := make(chan error, 1)
		go func() { done <- p.cmd.Wait() }()
		select {
		case p.err = <-done:
		case <-time.After(grace):
			_ = p.cmd.Process.Kill()
			p.err = <-done
		}
	})
	return p.err
}

// Stderr is what the plugin wrote to stderr (capped at 64 KiB); call it
// after Stop. It is raw plugin output: redact it before logging.
func (p *PluginProcess) Stderr() []byte { return bytes.Clone(p.stderr.buf) }
