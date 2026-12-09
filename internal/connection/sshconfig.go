package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kevinburke/ssh_config"
)

// SSHEnv is everything ResolveSSH and DialSSH read from the local machine.
// It is a struct so that both are testable without touching the real ~/.ssh.
type SSHEnv struct {
	Home   string
	Getenv func(string) string
	// LocalUser is the default remote user, like ssh's own default.
	LocalUser string
	// ConfigFile is the ssh_config to read; "" means ~/.ssh/config. A missing
	// file is fine.
	ConfigFile string
}

// OSSSHEnv returns the SSHEnv of the current process.
func OSSSHEnv() (SSHEnv, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return SSHEnv{}, fmt.Errorf("find home directory: %w", err)
	}
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	return SSHEnv{Home: home, Getenv: os.Getenv, LocalUser: user}, nil
}

// SSHDestination is a fully resolved SSH destination.
type SSHDestination struct {
	// Spec is what the user wrote: an alias, user@host or ssh://user@host:port.
	Spec     string
	HostName string
	User     string
	Port     int
	// IdentityFiles are explicit keys; empty means the OpenSSH defaults.
	IdentityFiles []string
	// IdentityAgent overrides SSH_AUTH_SOCK; "none" disables the agent.
	IdentityAgent   string
	KnownHostsFiles []string
	// ProxyJump is a comma-separated list of jump hosts, each resolved like Spec.
	ProxyJump string
	// FromConfig is true when ~/.ssh/config had an entry for the alias.
	FromConfig bool
}

// Addr is host:port for dialing and known_hosts lookups.
func (d SSHDestination) Addr() string {
	return net.JoinHostPort(d.HostName, strconv.Itoa(d.Port))
}

// String is user@host:port, for messages.
func (d SSHDestination) String() string {
	return d.User + "@" + d.Addr()
}

// ResolveSSH turns an alias, user@host[:port] or ssh://user@host[:port] into a
// destination, applying ~/.ssh/config the way ssh(1) does for the keys
// StackDoctor uses (HostName, User, Port, IdentityFile, IdentityAgent,
// UserKnownHostsFile, ProxyJump). Values on the command line win over the file.
func ResolveSSH(env SSHEnv, spec string) (SSHDestination, error) {
	user, host, port, err := splitSSHSpec(spec)
	if err != nil {
		return SSHDestination{}, err
	}
	d := SSHDestination{Spec: spec, HostName: host, User: user}

	cfg, err := loadSSHConfig(env)
	if err != nil {
		return SSHDestination{}, err
	}
	get := func(key string) string {
		if cfg == nil {
			return ""
		}
		v, _ := cfg.Get(host, key)
		return v
	}
	getAll := func(key string) []string {
		if cfg == nil {
			return nil
		}
		v, _ := cfg.GetAll(host, key)
		return v
	}

	if hn := get("HostName"); hn != "" {
		d.HostName = expandTokens(hn, host, "", env)
		d.FromConfig = true
	}
	if d.User == "" {
		d.User = get("User")
	}
	if d.User == "" {
		d.User = env.LocalUser
	}
	if d.User == "" {
		return SSHDestination{}, fmt.Errorf("ssh %s: no user given and the local user is unknown; use user@host", spec)
	}
	if port == 0 {
		if p := get("Port"); p != "" {
			port, err = strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return SSHDestination{}, fmt.Errorf("ssh %s: invalid Port %q in ssh config", spec, p)
			}
		}
	}
	if port == 0 {
		port = 22
	}
	d.Port = port
	for _, f := range getAll("IdentityFile") {
		d.IdentityFiles = append(d.IdentityFiles, expandPath(expandTokens(f, d.HostName, d.User, env), env))
	}
	if a := get("IdentityAgent"); a != "" {
		if a == "none" || a == "SSH_AUTH_SOCK" {
			d.IdentityAgent = a
		} else {
			d.IdentityAgent = expandPath(expandTokens(a, d.HostName, d.User, env), env)
		}
	}
	for _, f := range getAll("UserKnownHostsFile") {
		for _, one := range strings.Fields(f) {
			if one != "/dev/null" {
				d.KnownHostsFiles = append(d.KnownHostsFiles, expandPath(expandTokens(one, d.HostName, d.User, env), env))
			}
		}
	}
	if len(d.KnownHostsFiles) == 0 {
		d.KnownHostsFiles = []string{
			filepath.Join(env.Home, ".ssh", "known_hosts"),
			filepath.Join(env.Home, ".ssh", "known_hosts2"),
		}
	}
	if pj := get("ProxyJump"); pj != "" && !strings.EqualFold(pj, "none") {
		d.ProxyJump = pj
	}
	if get("User") != "" || get("Port") != "" || len(d.IdentityFiles) > 0 || d.ProxyJump != "" {
		d.FromConfig = true
	}
	if err := validateSSHHost(d.HostName); err != nil {
		return SSHDestination{}, fmt.Errorf("ssh %s: %w", spec, err)
	}
	return d, nil
}

// ParseSSHSpec checks the syntax of an SSH destination without reading any
// file and returns its parts; user and port may be empty/zero.
func ParseSSHSpec(spec string) (user, host string, port int, err error) {
	return splitSSHSpec(spec)
}

// splitSSHSpec parses alias, user@host, user@host:port, [v6]:port or ssh://user@host:port.
func splitSSHSpec(spec string) (user, host string, port int, err error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", "", 0, errors.New("empty ssh destination")
	}
	if strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n'\"`$;|&<>\\") {
		return "", "", 0, fmt.Errorf("invalid ssh destination %q", spec)
	}
	if strings.HasPrefix(s, "ssh://") {
		u, perr := url.Parse(s)
		if perr != nil {
			return "", "", 0, fmt.Errorf("invalid ssh destination %q: %w", spec, perr)
		}
		if _, hasPw := u.User.Password(); hasPw {
			return "", "", 0, fmt.Errorf("ssh destination %q must not contain a password; use ssh-agent or a key", spec)
		}
		if u.Path != "" && u.Path != "/" {
			return "", "", 0, fmt.Errorf("ssh destination %q must not have a path", spec)
		}
		user = u.User.Username()
		host = u.Hostname()
		if p := u.Port(); p != "" {
			port, err = parsePort(p, spec)
		}
		return user, host, port, err
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		user, s = s[:i], s[i+1:]
		if user == "" {
			return "", "", 0, fmt.Errorf("invalid ssh destination %q: empty user", spec)
		}
	}
	host = s
	if h, p, serr := net.SplitHostPort(s); serr == nil {
		host = h
		port, err = parsePort(p, spec)
	}
	if host == "" {
		return "", "", 0, fmt.Errorf("invalid ssh destination %q: empty host", spec)
	}
	return user, host, port, err
}

func parsePort(p, spec string) (int, error) {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port in ssh destination %q", spec)
	}
	return n, nil
}

func validateSSHHost(h string) error {
	if h == "" || strings.HasPrefix(h, "-") || strings.ContainsAny(h, " \t/@'\"`$;|&<>\\") {
		return fmt.Errorf("invalid host name %q", h)
	}
	return nil
}

func loadSSHConfig(env SSHEnv) (*ssh_config.Config, error) {
	path := env.ConfigFile
	if path == "" {
		path = filepath.Join(env.Home, ".ssh", "config")
	}
	f, err := os.Open(path) //nolint:gosec // the user's ssh config
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ssh config: %w", err)
	}
	defer f.Close()
	cfg, err := ssh_config.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("parse ssh config %s: %w", path, err)
	}
	return cfg, nil
}

// expandTokens handles the ssh_config tokens StackDoctor needs: %h host,
// %r remote user, %u local user, %d home, %% literal.
func expandTokens(s, host, remoteUser string, env SSHEnv) string {
	if !strings.Contains(s, "%") {
		return s
	}
	r := strings.NewReplacer("%%", "%", "%h", host, "%r", remoteUser, "%u", env.LocalUser, "%d", env.Home)
	return r.Replace(s)
}

func expandPath(p string, env SSHEnv) string {
	if p == "~" {
		return env.Home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(env.Home, p[2:])
	}
	if !filepath.IsAbs(p) {
		return filepath.Join(env.Home, ".ssh", p)
	}
	return p
}
