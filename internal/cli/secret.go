package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/causewalk/causewalk/internal/model"
)

func newSecretCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Store database passwords in the OS keyring",
		Long: "Database logins (postgres: entries of a target) refer to passwords as keyring://NAME.\n" +
			"These commands store and remove them in the OS keyring (macOS Keychain, Secret Service\n" +
			"on Linux). Causewalk never writes passwords to its config files and never prints them.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set NAME",
		Short: "Store a password (read from the terminal without echo, or from stdin)",
		Example: "  causewalk secret set prod-pg\n" +
			"  printf '%s' \"$PGPASSWORD\" | causewalk secret set prod-pg",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := model.ValidateName("secret", name); err != nil {
				return usageError{err}
			}
			if d.secrets == nil {
				return errors.New("no keyring available")
			}
			pw, err := readSecret(cmd.InOrStdin(), cmd.ErrOrStderr(), name)
			if err != nil {
				return err
			}
			if err := d.secrets.Set(name, pw); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stored %s in the OS keyring. Refer to it as password: keyring://%s\n", name, name)
			return nil
		},
	}, &cobra.Command{
		Use:   "delete NAME",
		Short: "Remove a password from the OS keyring",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := model.ValidateName("secret", args[0]); err != nil {
				return usageError{err}
			}
			if d.secrets == nil {
				return errors.New("no keyring available")
			}
			if err := d.secrets.Delete(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s.\n", args[0])
			return nil
		},
	})
	return cmd
}

// maxSecret bounds what is read from stdin.
const maxSecret = 4096

// readSecret reads a password without echo from a terminal, or the first
// line of a pipe. It is never logged or printed.
func readSecret(in io.Reader, prompt io.Writer, name string) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // file descriptors fit in int
		fmt.Fprintf(prompt, "Password for %s: ", name)
		b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // file descriptors fit in int
		fmt.Fprintln(prompt)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return nonEmpty(string(b))
	}
	line, err := bufio.NewReader(io.LimitReader(in, maxSecret)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return nonEmpty(strings.TrimRight(line, "\r\n"))
}

func nonEmpty(s string) (string, error) {
	if s == "" {
		return "", usageError{errors.New("empty password")}
	}
	return s, nil
}
