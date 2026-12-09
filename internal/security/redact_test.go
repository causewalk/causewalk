package security

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"jdbc:postgresql://app:hunter2@db:5432/x", "jdbc:postgresql://app:****@db:5432/x"},
		{"redis://:s3cret@cache:6379/0", "redis://:****@cache:6379/0"},
		{"connecting to http://db:5432 ok", "connecting to http://db:5432 ok"},
		{"Authorization: Bearer abcdefghijklmnop", "Authorization: Bearer ****"},
		{"password=hunter2 user=app", "password=**** user=app"},
		{`{"db_password": "hunter2", "user": "app"}`, `{"db_password": "****", "user": "app"}`},
		{"API_KEY: abc123xyz", "API_KEY: ****"},
		{"token is eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c here",
			"token is **** here"},
		{"aws AKIAIOSFODNN7EXAMPLE", "aws ****"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "[REDACTED PRIVATE KEY]"},
		// Must not over-redact ordinary diagnostics
		{"Bad file format reading the append only file", "Bad file format reading the append only file"},
		{"FATAL: password authentication failed for user \"app\"", "FATAL: password authentication failed for user \"app\""},
		{"Connection refused: redis/172.18.0.3:6379", "Connection refused: redis/172.18.0.3:6379"},
		{"postgres --password-file /run/secrets/db", "postgres --password-file /run/secrets/db"},
		{"mysql -h db -P 3306 -u app", "mysql -h db -P 3306 -u app"},
		{"redis-cli -h cache ping", "redis-cli -h cache ping"},
		{"token expired, refreshing", "token expired, refreshing"},
		{"bypass: true", "bypass: true"},
		{"Authorization: Digest username=\"u\", response=\"abc\"", "Authorization: Digest ****"},
		{`{"Authorization": "Bearer abcdefghijklmnop", "x": 1}`, `{"Authorization": "Bearer ****`},
	}
	for _, tt := range tests {
		if got := String(tt.in); got != tt.want {
			t.Errorf("String(%q)\n got %q\nwant %q", tt.in, got, tt.want)
		}
	}
}

func TestJSONMasksSensitiveKeysAndKeepsNumbers(t *testing.T) {
	t.Parallel()
	in := `{"env":{"POSTGRES_PASSWORD":"hunter2","REDIS_HOST":"redis","SPRING_DATASOURCE_URL":"jdbc:postgresql://u:p4ss@db/x"},"restart_count":14,"big":12345678901234567890,"lines":[{"text":"secret=abc"}]}`
	out, ok := JSON([]byte(in))
	if !ok {
		t.Fatal("JSON failed")
	}
	got := string(out)
	for _, leak := range []string{"hunter2", "p4ss", "abc\""} {
		if strings.Contains(got, leak) {
			t.Errorf("leaked %q: %s", leak, got)
		}
	}
	for _, keep := range []string{`"REDIS_HOST":"redis"`, `"restart_count":14`, `12345678901234567890`} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q: %s", keep, got)
		}
	}
	if out, ok := JSON([]byte(`{bad`)); ok || string(out) != `{bad` {
		t.Error("invalid JSON must be returned unchanged with ok=false")
	}
}

func TestStringMap(t *testing.T) {
	t.Parallel()
	got := StringMap(map[string]string{"com.example.secret": "x", "note": "pwd=y", "plain": "z"})
	if got["com.example.secret"] != Mask || got["note"] != "pwd="+Mask || got["plain"] != "z" {
		t.Errorf("StringMap = %v", got)
	}
}

// TestCorpus checks that no secret from testdata/redaction/corpus.txt survives.
// Each line is "<text containing a secret>\t<the secret>".
func TestCorpus(t *testing.T) {
	t.Parallel()
	f, err := os.Open("../../testdata/redaction/corpus.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		text, secret, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("corpus line without tab: %q", line)
		}
		text = strings.ReplaceAll(text, `\n`, "\n")
		n++
		if got := String(text); strings.Contains(got, secret) {
			t.Errorf("secret %q survived in %q", secret, got)
		}
	}
	if n < 10 {
		t.Fatalf("corpus too small (%d entries)", n)
	}
}

func TestLinesMultiLinePrivateKey(t *testing.T) {
	t.Parallel()
	in := []string{
		"loading key:",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA7bq0",
		"q9Zx1lQ2rT5vNw",
		"-----END RSA PRIVATE KEY-----",
		"password=hunter2 ready",
		"-----BEGIN EC PRIVATE KEY-----",
		"MHcCAQEEIBody",
	}
	got := strings.Join(Lines(in), "\n")
	for _, secret := range []string{"MIIEowIBAAKCAQEA7bq0", "q9Zx1lQ2rT5vNw", "hunter2", "MHcCAQEEIBody"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q survived:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "loading key:") || !strings.Contains(got, "password=**** ready") {
		t.Errorf("ordinary lines must survive:\n%s", got)
	}
}
