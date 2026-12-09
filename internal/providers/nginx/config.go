// Package nginx reads Nginx configuration for dependency inference. It only
// parses text: fetching the files is the docker provider's job.
package nginx

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// ConfigDir is where official and most derived images keep their configuration.
const ConfigDir = "/etc/nginx"

// passDirectives send requests to another server.
var passDirectives = map[string]string{
	"proxy_pass": "http", "grpc_pass": "grpc", "fastcgi_pass": "fastcgi",
	"uwsgi_pass": "uwsgi", "scgi_pass": "scgi", "memcached_pass": "memcached",
}

// References returns the backends named in upstream blocks and *_pass
// directives of the given files (path → content). Arguments with variables
// ($backend) and unix sockets are skipped: they cannot be resolved statically.
func References(files map[string]string) []model.HostReference {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	type pass struct{ directive, arg, file string }
	upstreams := map[string][]string{} // name → server addresses
	upstreamFile := map[string]string{}
	var passes []pass
	for _, path := range paths {
		var stack []string // enclosing block names: "upstream:<name>", "server", …
		var stmt []string
		for _, tok := range tokens(files[path]) {
			switch tok {
			case "{":
				name := ""
				if len(stmt) > 0 {
					name = stmt[0]
					if stmt[0] == "upstream" && len(stmt) > 1 {
						name = "upstream:" + stmt[1]
						upstreamFile[stmt[1]] = path
					}
				}
				stack = append(stack, name)
				stmt = nil
			case "}":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				stmt = nil
			case ";":
				if len(stmt) >= 2 {
					inUpstream := ""
					if len(stack) > 0 && strings.HasPrefix(stack[len(stack)-1], "upstream:") {
						inUpstream = strings.TrimPrefix(stack[len(stack)-1], "upstream:")
					}
					switch {
					case inUpstream != "" && stmt[0] == "server":
						upstreams[inUpstream] = append(upstreams[inUpstream], stmt[1])
					case passDirectives[stmt[0]] != "":
						passes = append(passes, pass{stmt[0], stmt[1], path})
					}
				}
				stmt = nil
			default:
				stmt = append(stmt, tok)
			}
		}
	}

	seen := map[string]bool{}
	var out []model.HostReference
	add := func(where, scheme, addr string, defaultPort uint16) {
		host, port, ok := hostPort(addr, defaultPort)
		if !ok {
			return
		}
		k := where + "|" + host + "|" + strconv.Itoa(int(port))
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, model.HostReference{Kind: model.ReferenceNginx, Where: where, Scheme: scheme, Host: host, Port: port})
	}
	names := make([]string, 0, len(upstreams))
	for n := range upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, s := range upstreams[n] {
			add("upstream "+n+" in "+upstreamFile[n], "", s, 80)
		}
	}
	for _, p := range passes {
		scheme, rest, ok := strings.Cut(p.arg, "://")
		if !ok {
			scheme, rest = passDirectives[p.directive], p.arg
		}
		authority, _, _ := strings.Cut(rest, "/")
		if _, isUpstream := upstreams[authority]; isUpstream {
			continue // listed above with its servers
		}
		def := uint16(80)
		if scheme == "https" || scheme == "grpcs" {
			def = 443
		}
		add(p.directive+" in "+p.file, scheme, authority, def)
	}
	return out
}

func hostPort(addr string, defaultPort uint16) (string, uint16, bool) {
	if addr == "" || strings.ContainsAny(addr, "$") || strings.HasPrefix(addr, "unix:") {
		return "", 0, false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, ""
	}
	port := defaultPort
	if portStr != "" {
		n, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return "", 0, false
		}
		port = uint16(n)
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	switch host {
	case "", "localhost", "127.0.0.1", "::1":
		return "", 0, false
	}
	return host, port, true
}

// tokens splits configuration text into words and the punctuation ; { }.
// Comments are dropped; quoted strings keep their content without quotes.
func tokens(src string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	var quote rune
	comment := false
	for _, r := range src {
		switch {
		case comment:
			if r == '\n' {
				comment = false
			}
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == '#':
			flush()
			comment = true
		case r == ';' || r == '{' || r == '}':
			flush()
			out = append(out, string(r))
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}
