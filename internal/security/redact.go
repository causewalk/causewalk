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
var sensitiveKey = regexp.MustCompile(`(?i)(passw|passwd|pwd|(^|[_.-])pass($|[_.-])|requirepass|masterauth|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth[_-]?key|client[_-]?secret|session[_-]?key|signing[_-]?key|dsn)`)

type rule struct {
	re   *regexp.Regexp
	repl string
}

// rules are applied in order to every free-text string (log lines, probe output, …).
var rules = []rule{
	// PEM private keys: drop everything from BEGIN to END (or to the end of the string).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), "[REDACTED PRIVATE KEY]"},
	// Credentials in URLs/DSNs: scheme://user:password@host
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]*):([^@\s/]+)@`), "${1}:" + Mask + "@"},
	// JSON Web Tokens
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), Mask},
	// Authorization headers
	{regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + Mask},
	// Well-known token formats
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), Mask},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`), Mask},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), Mask},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`), Mask},
	// key=value, key: value, "key": "value" with a sensitive key
	{regexp.MustCompile(`(?i)([\w.-]*(?:passw|passwd|pwd|[_.-]pass|requirepass|masterauth|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)[\w.-]*)("?\s*[:=]\s*["']?)([^\s"',;&}]+)`), "${1}${2}" + Mask},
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
