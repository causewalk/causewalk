package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/causewalk/causewalk/internal/connection"
)

func TestSecretSetAndDelete(t *testing.T) {
	t.Parallel()
	store := connection.MemorySecrets{}
	d := testDeps("")
	d.secrets = store

	var out, errOut bytes.Buffer
	cmd := newRootCmd(&out, &errOut, d)
	cmd.SetIn(strings.NewReader("Pg-S3cret\n"))
	cmd.SetArgs([]string{"secret", "set", "prod-pg"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if store["prod-pg"] != "Pg-S3cret" {
		t.Errorf("stored %q", store["prod-pg"])
	}
	if strings.Contains(out.String()+errOut.String(), "Pg-S3cret") {
		t.Error("the password was printed")
	}
	if !strings.Contains(out.String(), "keyring://prod-pg") {
		t.Errorf("output: %s", out.String())
	}

	for _, tt := range []struct {
		name, in string
		args     []string
		want     string
	}{
		{"empty password", "\n", []string{"secret", "set", "x"}, "empty password"},
		{"bad name", "pw\n", []string{"secret", "set", "a/b"}, "invalid secret name"},
		{"delete missing", "", []string{"secret", "delete", "nope"}, "secret not found"},
	} {
		c := newRootCmd(&out, &errOut, d)
		c.SetIn(strings.NewReader(tt.in))
		c.SetArgs(tt.args)
		if err := c.Execute(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.want)
		}
	}

	c := newRootCmd(&out, &errOut, d)
	c.SetArgs([]string{"secret", "delete", "prod-pg"})
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, ok := store["prod-pg"]; ok {
		t.Error("not deleted")
	}
}
