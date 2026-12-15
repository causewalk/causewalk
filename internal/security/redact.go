package security

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Mask replaces every redacted value.
const Mask = "****"

// sensitiveKey matches names of keys/variables whose values are secrets.
var sensitiveKey = regexp.MustCompile(`(?i)(passw|passwd|pwd|(^|[_.-])pass($|[_.-])|requirepass|masterauth|secret|token|api[_-]?key|apikey|access[_-]?key|account[_-]?key|shared[_-]?access|private[_-]?key|credential|auth[_-]?key|client[_-]?secret|session[_-]?key|signing[_-]?key|authorization|cookie|dsn)`)

// keyName matches a sensitive key inside free text, e.g. "DB_PASSWORD",
// "spring.datasource.password", "x-api-key", "pass".
const keyName = `[\w.-]*(?:passw|passwd|pwd|[_.-]pass\b|\bpass\b|requirepass|masterauth|secret|token|api[_-]?key|apikey|access[_-]?key|account[_-]?key|shared[_-]?access[_-]?key|private[_-]?key|credential)[\w.-]*`

// keySep is what joins a key and its value: =, :, => with optional quotes/spaces.
const keySep = `["']?\s*(?:=>|[:=])\s*`

type rule struct {
	re   *regexp.Regexp
	repl string
}

// rules are applied in order to every free-text string (log lines, probe
// output, start errors, …). The corpus in testdata/redaction lists what they
// must catch; add a corpus line for every new pattern.
var rules = []rule{
	// PEM private keys: drop everything from BEGIN to END (or to the end of the string).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), "[REDACTED PRIVATE KEY]"},
	// Credentials in URLs/DSNs: scheme://user:password@host (user may be empty: redis://:pw@host)
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]*):([^@\s/]+)@`), "${1}:" + Mask + "@"},
	// Oracle thin JDBC: jdbc:oracle:thin:user/password@host
	{regexp.MustCompile(`(jdbc:oracle:thin:[^/\s@:]+/)([^@\s]+)@`), "${1}" + Mask + "@"},
	// Webhook URLs whose path is the secret
	{regexp.MustCompile(`(https://hooks\.slack\.com/services/)[A-Za-z0-9/]+`), "${1}" + Mask},
	// Azure SAS signature in a URL query
	{regexp.MustCompile(`([?&]sig=)[^&\s"']+`), "${1}" + Mask},
	// HTTP headers whose whole value is a credential. The rest of the line goes:
	// Digest and JSON forms carry quotes and commas. The scheme stays visible.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization"?\s*:\s*"?)((?:bearer|basic|digest|token|apikey|negotiate|ntlm|aws4-hmac-sha256)\s+)?[^\r\n]+`), "${1}${2}" + Mask},
	{regexp.MustCompile(`(?i)\b((?:set-)?cookie"?\s*:\s*"?)[^\r\n]+`), "${1}" + Mask},
	// JSON Web Tokens
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), Mask},
	// Authorization schemes inline (curl -H "Authorization: Bearer …" is caught above)
	{regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + Mask},
	// Well-known token formats
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), Mask},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`), Mask},
	{regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20,}`), Mask},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), Mask},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`), Mask},
	{regexp.MustCompile(`\b[sr]k_(?:live|test)_[0-9A-Za-z]{10,}`), Mask},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), Mask},
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), Mask},
	{regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{20,}`), Mask},
	{regexp.MustCompile(`\bhv[sb]\.[A-Za-z0-9_-]{10,}`), Mask},
	{regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`), Mask},
	// Command-line flags: --password x, --db-password=x, --token x
	{regexp.MustCompile(`(?i)(\s--?(?:[\w-]*-)?(?:password|passwd|pass|token|secret|api-key|apikey|access-key)(?:=|\s+))([^\s"']+|"[^"]*"|'[^']*')`), "${1}" + Mask},
	// redis-cli -a <password>
	{regexp.MustCompile(`(\bredis-cli\b[^\n]*?\s-a\s+)(\S+)`), "${1}" + Mask},
	// mysql/mariadb -p<password> (no space; -P is the port)
	{regexp.MustCompile(`(\b(?:mysql|mysqladmin|mysqldump|mariadb|mariadb-admin|mariadb-dump)\b[^\n]*?\s-p)([^\s-]\S*)`), "${1}" + Mask},
	// SQL: CREATE/ALTER ROLE … [ENCRYPTED] PASSWORD 'x' (PostgreSQL), IDENTIFIED BY 'x' (MySQL);
	// statement text reaches reports through pg_stat_activity.
	{regexp.MustCompile(`(?i)(\bpassword\s+)E?'(?:[^']|'')*'`), "${1}'" + Mask + "'"},
	{regexp.MustCompile(`(?i)(\bidentified\s+(?:with\s+\S+\s+)?by\s+)'(?:[^']|'')*'`), "${1}'" + Mask + "'"},
	// key = "quoted value with spaces" / 'single quoted'
	{regexp.MustCompile(`(?i)(` + keyName + `` + keySep + `)"[^"]*"`), "${1}\"" + Mask + "\""},
	{regexp.MustCompile(`(?i)(` + keyName + `` + keySep + `)'[^']*'`), "${1}'" + Mask + "'"},
	// key=value, key: value, "key": "value", key => value
	{regexp.MustCompile(`(?i)(` + keyName + `)(` + keySep + `["']?)([^\s"',;&}]+)`), "${1}${2}" + Mask},
}

// String redacts secrets in free text.
func String(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// IsSensitiveKey reports whether a key/variable name usually holds a secret.
func IsSensitiveKey(k string) bool { return sensitiveKey.MatchString(k) }

// Value redacts a decoded JSON-like value in place and returns it: strings are
// passed through String, and any string under a sensitive key is masked entirely.
func Value(v any) any {
	switch t := v.(type) {
	case string:
		return String(t)
	case map[string]any:
		for k, child := range t {
			if s, ok := child.(string); ok && IsSensitiveKey(k) && s != "" {
				t[k] = Mask
				continue
			}
			t[k] = Value(child)
		}
		return t
	case []any:
		for i, child := range t {
			t[i] = Value(child)
		}
		return t
	default:
		return v
	}
}

// StringMap redacts a map of strings (labels, environment) and returns a copy.
func StringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) && v != "" {
			out[k] = Mask
			continue
		}
		out[k] = String(v)
	}
	return out
}

// JSON redacts every string inside a JSON document. Numbers keep their exact
// representation. Invalid JSON is returned unchanged with ok=false.
func JSON(raw []byte) (out []byte, ok bool) {
	if !json.Valid(raw) {
		return raw, false
	}
	if !bytes.ContainsAny(raw, `"`) {
		return raw, true // no strings, nothing to redact
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw, false
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(Value(v)); err != nil {
		return raw, false
	}
	return []byte(strings.TrimSuffix(buf.String(), "\n")), true
}

var (
	pemBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// Lines redacts a sequence of lines that belong together, such as the lines of
// one container's log. Besides String on every line it masks multi-line secrets
// that no single line reveals: the body of a PEM private key printed over
// several lines. An unterminated block masks everything after BEGIN.
func Lines(lines []string) []string {
	out := make([]string, len(lines))
	var r LineRedactor
	for i, l := range lines {
		out[i] = r.Line(l)
	}
	return out
}

// LineRedactor redacts the lines of one log as they arrive, one at a time,
// with the same result as Lines on the whole sequence. The zero value is
// ready to use; use one per log.
type LineRedactor struct {
	inKey bool
}

// Line redacts the next line of the log.
func (r *LineRedactor) Line(l string) string {
	switch {
	case r.inKey && pemEnd.MatchString(l):
		r.inKey = false
		return "[REDACTED PRIVATE KEY]"
	case r.inKey:
		return "[REDACTED PRIVATE KEY]"
	case pemBegin.MatchString(l) && !pemEnd.MatchString(l):
		r.inKey = true
		return String(l) // masks from BEGIN to the end of the line
	default:
		return String(l)
	}
}
