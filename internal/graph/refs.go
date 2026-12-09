package graph

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// maxReferences bounds the host references kept per container.
const maxReferences = 50

var (
	// urlAuthority finds "scheme://authority" anywhere in a value, which covers
	// plain URLs, DSNs and JDBC URLs (jdbc:postgresql://db:5432/app). The
	// authority may list several hosts (mongodb://a:1,b:2/db).
	urlAuthority = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\s;"'<>]+)`)
	hostname     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9])?$`)
	// hostKey matches settings that hold bare host[:port] lists.
	hostKey = regexp.MustCompile(`(?i)(_HOST|_HOSTNAME|_HOSTS|_SERVER|_SERVERS|_ADDR|_ADDRESS|_ADDRESSES|_BROKERS|_NODES|BOOTSTRAP_SERVERS|_ENDPOINT)$`)
	// secretKey settings are skipped entirely, even if a value looks like a host.
	secretKey = regexp.MustCompile(`(?i)(PASS|SECRET|TOKEN|_KEY$|PRIVATE|CREDENTIAL)`)
)

// EnvReferences extracts the hosts a container's environment points at, from
// URL/DSN values (any key) and from host settings (REDIS_HOST=redis, with
// REDIS_PORT as the port). Only host, port, scheme and the variable name are
// returned: the value itself, which may contain credentials, is dropped.
// Loopback and wildcard addresses are skipped.
func EnvReferences(env []string) []model.HostReference {
	vars := map[string]string{}
	var keys []string
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || v == "" || secretKey.MatchString(k) {
			continue
		}
		vars[k] = v
		keys = append(keys, k)
	}
	sort.Strings(keys)

	seen := map[string]bool{}
	var out []model.HostReference
	add := func(key, scheme, host string, port uint16) {
		if !usableHost(host) || len(out) >= maxReferences {
			return
		}
		k := key + "|" + host + "|" + strconv.Itoa(int(port))
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, model.HostReference{Kind: model.ReferenceEnv, Where: key, Scheme: strings.ToLower(scheme), Host: strings.ToLower(host), Port: port})
	}

	for _, k := range keys {
		v := vars[k]
		if ms := urlAuthority.FindAllStringSubmatch(v, -1); len(ms) > 0 {
			for _, m := range ms {
				authority := m[2]
				if at := strings.LastIndex(authority, "@"); at >= 0 {
					authority = authority[at+1:]
				}
				for _, hp := range strings.Split(authority, ",") {
					if host, port, ok := splitHostPort(hp); ok {
						add(k, m[1], host, port)
					}
				}
			}
			continue
		}
		if !hostKey.MatchString(k) {
			continue
		}
		var defaultPort uint16
		if p, ok := vars[strings.TrimSuffix(strings.TrimSuffix(k, "NAME"), "_HOST")+"_PORT"]; ok {
			if n, err := strconv.ParseUint(p, 10, 16); err == nil {
				defaultPort = uint16(n)
			}
		}
		for _, hp := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			host, port, ok := splitHostPort(hp)
			if !ok {
				continue
			}
			if port == 0 {
				port = defaultPort
			}
			add(k, "", host, port)
		}
	}
	return out
}

// splitHostPort parses "host", "host:port", "[v6]:port" or a bare IPv6 address.
func splitHostPort(s string) (string, uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, false
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), 0, true
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		host, portStr = s, ""
	}
	var port uint16
	if portStr != "" {
		n, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return "", 0, false
		}
		port = uint16(n)
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), port, true
	}
	if !hostname.MatchString(host) || !strings.ContainsAny(strings.ToLower(host), "abcdefghijklmnopqrstuvwxyz") {
		return "", 0, false
	}
	return host, port, true
}

func usableHost(h string) bool {
	switch strings.ToLower(h) {
	case "", "localhost", "0.0.0.0", "::", "::1", "true", "false", "null", "none":
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return true
}
