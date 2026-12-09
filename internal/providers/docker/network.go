package docker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/graph"
	"github.com/stackdoctor/stackdoctor/internal/model"
	"github.com/stackdoctor/stackdoctor/internal/providers/nginx"
)

// Bounds for reading Nginx configuration out of a container.
const (
	maxNginxArchive = 4 << 20   // bytes of tar read at most
	maxNginxFile    = 256 << 10 // a larger file is skipped
	maxNginxTotal   = 1 << 20   // configuration text kept at most
	// maxConnections bounds established connections kept per container.
	maxConnections = 500
)

var containerIDLike = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// networkOf builds the container.network payload. Environment values are
// reduced to host references here and never stored.
func networkOf(c ContainerJSON, extra []model.HostReference) model.ContainerNetwork {
	n := model.ContainerNetwork{Mode: c.HostConfig.NetworkMode, Networks: []model.NetworkAttachment{}}
	names := make([]string, 0, len(c.NetworkSettings.Networks))
	for name := range c.NetworkSettings.Networks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ep := c.NetworkSettings.Networks[name]
		seen := map[string]bool{}
		var aliases []string
		for _, a := range append(append([]string(nil), ep.Aliases...), ep.DNSNames...) {
			if a == "" || seen[a] || containerIDLike.MatchString(a) {
				continue
			}
			seen[a] = true
			aliases = append(aliases, a)
		}
		sort.Strings(aliases)
		n.Networks = append(n.Networks, model.NetworkAttachment{
			Name: name, IP: ep.IPAddress, IPv6: ep.GlobalIPv6Address, Gateway: ep.Gateway, Aliases: aliases,
		})
	}
	for spec := range c.Config.ExposedPorts {
		p, proto, _ := strings.Cut(spec, "/")
		if proto != "" && proto != "tcp" {
			continue
		}
		if v, err := strconv.ParseUint(p, 10, 16); err == nil {
			n.ExposedPorts = append(n.ExposedPorts, uint16(v))
		}
	}
	sort.Slice(n.ExposedPorts, func(i, j int) bool { return n.ExposedPorts[i] < n.ExposedPorts[j] })
	n.References = append(graph.EnvReferences(c.Config.Env), extra...)
	return n
}

// nginxReferences reads the container's Nginx configuration through the
// archive endpoint (GET) and returns its backends.
func nginxReferences(ctx context.Context, c *Client, id string) ([]model.HostReference, error) {
	rc, err := c.ContainerArchive(ctx, id, nginx.ConfigDir, maxNginxArchive)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	files := map[string]string{}
	total := 0
	tr := tar.NewReader(rc)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read %s archive: %w", nginx.ConfigDir, err)
		}
		if h.Typeflag != tar.TypeReg || h.Size > maxNginxFile || total+int(h.Size) > maxNginxTotal || !nginxConfigFile(h.Name) {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxNginxFile))
		if err != nil {
			break
		}
		total += len(b)
		// The archive is rooted at the directory's base name ("nginx/…").
		files["/etc/"+strings.TrimPrefix(h.Name, "/")] = string(b)
	}
	return nginx.References(files), nil
}

func nginxConfigFile(name string) bool {
	return strings.HasSuffix(name, ".conf") || strings.Contains(name, "/sites-enabled/") || strings.Contains(name, "/conf.d/")
}

// pidRef ties a container to the init PID Docker reported for it.
type pidRef struct {
	svc    model.ServiceID
	name   string
	fullID string
	pid    int
}

// connections reads the TCP tables of each container's network namespace
// from /proc on the Docker host. A PID is only trusted if its cgroup names
// the container: when Docker runs in a VM (Docker Desktop) or on another
// machine, the PID means nothing here and is ignored.
func connections(ctx context.Context, exec connection.Executor, target string, refs []pidRef) (map[model.ServiceID]model.ContainerConnections, []model.CapabilityGap) {
	out := map[model.ServiceID]model.ContainerConnections{}
	if len(refs) == 0 {
		return out, nil
	}
	gap := func(reason string) []model.CapabilityGap {
		return []model.CapabilityGap{{Target: target, Provider: Name, Check: "connections", Reason: reason}}
	}

	files := map[string][]string{} // path → lines
	var stderr []string
	for start := 0; start < len(refs); start += connection.MaxPIDsPerCommand {
		batch := refs[start:min(start+connection.MaxPIDsPerCommand, len(refs))]
		args := make([]string, len(batch))
		for i, r := range batch {
			args[i] = strconv.Itoa(r.pid)
		}
		res, err := exec.Run(ctx, connection.CmdProcNetTCP, args...)
		if errors.Is(err, connection.ErrCommandNotFound) {
			return out, gap("grep is not available on the Docker host; observed TCP edges skipped")
		}
		if err != nil {
			return out, gap(fmt.Sprintf("could not read /proc on the Docker host: %v", err))
		}
		sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			path, line, ok := strings.Cut(sc.Text(), ":")
			if ok {
				files[path] = append(files[path], line)
			}
		}
		if s := strings.TrimSpace(string(res.Stderr)); s != "" {
			stderr = append(stderr, s)
		}
	}

	var notOurs, unreadable int
	for _, r := range refs {
		base := "/proc/" + strconv.Itoa(r.pid) + "/"
		cg, ok := files[base+"cgroup"]
		if !ok {
			unreadable++
			continue
		}
		if !strings.Contains(strings.Join(cg, "\n"), r.fullID) {
			notOurs++
			continue
		}
		tcp, ok4 := files[base+"net/tcp"]
		tcp6, ok6 := files[base+"net/tcp6"]
		if !ok4 && !ok6 {
			unreadable++
			continue
		}
		out[r.svc] = parseProcNetTCP(append(tcp, tcp6...))
	}

	var gaps []model.CapabilityGap
	switch {
	case len(out) == 0 && notOurs > 0:
		gaps = gap("container PIDs do not belong to this machine (Docker runs in a VM or on another host); observed TCP edges skipped")
	case len(out) == 0:
		reason := "/proc of the Docker host is not readable from here (Docker Desktop runs it in a VM); observed TCP edges skipped"
		if hint := permissionHint(stderr); hint != "" {
			reason = hint
		}
		gaps = gap(reason)
	case unreadable+notOurs > 0:
		gaps = gap(fmt.Sprintf("socket tables of %d of %d containers could not be read; their observed TCP edges are missing", unreadable+notOurs, len(refs)))
	}
	return out, gaps
}

func permissionHint(stderr []string) string {
	for _, s := range stderr {
		if strings.Contains(s, "Permission denied") {
			return "no permission to read container socket tables under /proc (run as a user that may read other users' /proc/<pid>/net); observed TCP edges skipped"
		}
	}
	return ""
}

// parseProcNetTCP reads /proc/<pid>/net/tcp and tcp6 lines.
func parseProcNetTCP(lines []string) model.ContainerConnections {
	c := model.ContainerConnections{Listening: []uint16{}, Established: []model.TCPConnection{}}
	listening := map[uint16]bool{}
	seen := map[model.TCPConnection]bool{}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] == "sl" {
			continue
		}
		local, lok := hexAddr(f[1])
		remote, rok := hexAddr(f[2])
		if !lok || !rok {
			continue
		}
		switch f[3] {
		case "0A": // LISTEN
			_, p, err := net.SplitHostPort(local)
			if err != nil {
				continue
			}
			if n, err := strconv.ParseUint(p, 10, 16); err == nil && !listening[uint16(n)] {
				listening[uint16(n)] = true
				c.Listening = append(c.Listening, uint16(n))
			}
		case "01": // ESTABLISHED
			tc := model.TCPConnection{Local: local, Remote: remote}
			if seen[tc] {
				continue
			}
			if len(c.Established) >= maxConnections {
				c.Truncated = true
				continue
			}
			seen[tc] = true
			c.Established = append(c.Established, tc)
		}
	}
	sort.Slice(c.Listening, func(i, j int) bool { return c.Listening[i] < c.Listening[j] })
	return c
}

// hexAddr decodes "0100007F:1F90" (IPv4) or a 32-hex-digit IPv6 address. The
// kernel prints each 32-bit word in host byte order (little endian on x86 and
// arm64). IPv4-mapped IPv6 addresses are returned as IPv4.
func hexAddr(s string) (string, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", false
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", false
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), true
}

// sharedNetGap explains why containers on the host network (or another
// container's) have no observed edges: their socket table is the host's, so a
// connection there cannot be attributed to them.
func sharedNetGap(target string, names []string) model.CapabilityGap {
	sort.Strings(names)
	list := strings.Join(names, ", ")
	if len(names) > 5 {
		list = strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return model.CapabilityGap{Target: target, Provider: Name, Check: "connections",
		Reason: fmt.Sprintf("%d containers share the host's (or another container's) network namespace (%s); their connections cannot be told apart from the host's, so they have no observed TCP edges", len(names), list)}
}
