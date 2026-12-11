package graph

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/causewalk/causewalk/internal/model"
)

// Options controls Infer.
type Options struct {
	// Weak adds low-confidence edges from shared Docker networks. They are
	// never used for root-cause attribution (correlation ignores low edges)
	// and are off by default because they are guesses.
	Weak bool
}

// backingTypes are service types other services typically depend on. A shared
// network only yields a weak edge towards one of these.
var backingTypes = map[string]bool{
	"postgres": true, "mysql": true, "mariadb": true, "mongodb": true, "redis": true, "valkey": true,
	"memcached": true, "elasticsearch": true, "opensearch": true, "cassandra": true, "clickhouse": true,
	"kafka": true, "zookeeper": true, "rabbitmq": true, "nats": true, "minio": true, "etcd": true,
}

// defaultNetworks are not user-defined: sharing one says nothing.
var defaultNetworks = map[string]bool{"bridge": true, "host": true, "none": true}

// Infer derives all dependency edges: declared ones (InferDeclared), host
// references in env vars and Nginx configuration, TCP connections observed at
// scan time and, with opt.Weak, shared networks. Edges between the same pair
// from different sources are all kept; renderers collapse them.
func Infer(svcs []model.Service, obs []model.Observation, opt Options) ([]model.Edge, []Unresolved) {
	edges, unresolved := InferDeclared(svcs)
	w := newWorld(svcs, obs)
	edges = append(edges, w.references()...)
	edges = append(edges, workloadDependencies(w.byID, obs)...)
	edges = append(edges, w.observed()...)
	if opt.Weak {
		edges = append(edges, w.shared(edges)...)
	}
	return dedupe(edges), unresolved
}

// world indexes what the observations say about container networking.
type world struct {
	svcs     []model.Service
	byID     map[model.ServiceID]model.Service
	idx      index
	nets     map[model.ServiceID]model.ContainerNetwork
	conns    map[model.ServiceID]model.ContainerConnections
	states   map[model.ServiceID]model.ContainerState
	byIP     map[string]model.ServiceID   // target|ip
	gateways map[string]bool              // target|ip
	members  map[string][]model.ServiceID // target|network
}

func newWorld(svcs []model.Service, obs []model.Observation) world {
	w := world{
		svcs: svcs, byID: map[model.ServiceID]model.Service{}, idx: newIndex(svcs),
		nets: map[model.ServiceID]model.ContainerNetwork{}, conns: map[model.ServiceID]model.ContainerConnections{},
		states: map[model.ServiceID]model.ContainerState{},
		byIP:   map[string]model.ServiceID{}, gateways: map[string]bool{}, members: map[string][]model.ServiceID{},
	}
	for _, s := range svcs {
		w.byID[s.ID] = s
	}
	for _, o := range obs {
		s, ok := w.byID[o.Service]
		if !ok {
			continue
		}
		switch o.Kind {
		case model.ObsContainerNetwork:
			var n model.ContainerNetwork
			if o.Decode(&n) != nil {
				continue
			}
			w.nets[s.ID] = n
			for _, a := range n.Networks {
				for _, ip := range []string{a.IP, a.IPv6} {
					if ip != "" {
						w.byIP[s.Target+"|"+ip] = s.ID
					}
				}
				if a.Gateway != "" {
					w.gateways[s.Target+"|"+a.Gateway] = true
				}
				w.members[s.Target+"|"+a.Name] = append(w.members[s.Target+"|"+a.Name], s.ID)
			}
		case model.ObsContainerConnections:
			var c model.ContainerConnections
			if o.Decode(&c) == nil {
				w.conns[s.ID] = c
			}
		case model.ObsContainerState:
			var st model.ContainerState
			if o.Decode(&st) == nil {
				w.states[s.ID] = st
			}
		}
	}
	return w
}

// references resolves env and Nginx host references to services.
func (w world) references() []model.Edge {
	var out []model.Edge
	for _, s := range w.svcs {
		n, ok := w.nets[s.ID]
		if !ok {
			continue
		}
		for _, ref := range n.References {
			src := model.EdgeFromEnvVar
			if ref.Kind == model.ReferenceNginx {
				src = model.EdgeFromNginxUpstream
			}
			for _, to := range w.resolveHost(s, ref.Host, ref.Port) {
				out = append(out, model.Edge{From: s.ID, To: to, Source: src, Confidence: src.DefaultConfidence(),
					Evidence: fmt.Sprintf("%s %s points at %s", displayName(s), ref.Where, hostPortText(ref.Host, ref.Port))})
			}
		}
	}
	return out
}

// resolveHost finds the services a host name or IP reaches from s: an IP of
// a container, a published port on a network gateway, or a name Docker's DNS
// resolves on a network s shares. Ambiguous names (several Compose projects)
// resolve to nothing rather than to a guess.
func (w world) resolveHost(s model.Service, host string, port uint16) []model.ServiceID {
	if ip := net.ParseIP(host); ip != nil {
		if id, ok := w.byIP[s.Target+"|"+ip.String()]; ok && id != s.ID {
			return []model.ServiceID{id}
		}
		if w.gateways[s.Target+"|"+ip.String()] && port != 0 {
			return w.publisher(s, port)
		}
		return nil
	}
	host = strings.ToLower(host)
	var found []model.ServiceID
	if n, ok := w.nets[s.ID]; ok && len(n.Networks) > 0 {
		seen := map[model.ServiceID]bool{}
		for _, a := range n.Networks {
			for _, id := range w.members[s.Target+"|"+a.Name] {
				if id == s.ID || seen[id] || !w.answersTo(id, a.Name, host) {
					continue
				}
				seen[id] = true
				found = append(found, id)
			}
		}
		if len(found) > 0 {
			if !w.idx.sameProject(found) {
				return nil
			}
			sort.Slice(found, func(i, j int) bool { return found[i] < found[j] })
			return found
		}
	}
	// Without network data (or no match on a shared network), fall back to the
	// declared-dependency rules: same project, unique service, container name.
	for _, id := range w.idx.resolve(s, host) {
		if id != s.ID {
			found = append(found, id)
		}
	}
	return found
}

// answersTo reports whether container id is reachable as host on network.
func (w world) answersTo(id model.ServiceID, network, host string) bool {
	s := w.byID[id]
	if strings.EqualFold(s.Name, host) {
		return true
	}
	for _, a := range w.nets[id].Networks {
		if a.Name != network {
			continue
		}
		for _, alias := range a.Aliases {
			if strings.EqualFold(alias, host) {
				return true
			}
		}
	}
	return false
}

// publisher is the container that publishes hostPort on s's target.
func (w world) publisher(s model.Service, hostPort uint16) []model.ServiceID {
	for _, other := range w.svcs {
		if other.Target != s.Target || other.ID == s.ID {
			continue
		}
		for _, p := range w.states[other.ID].Ports {
			if p.HostPort == hostPort && p.Protocol == "tcp" {
				return []model.ServiceID{other.ID}
			}
		}
	}
	return nil
}

// observed turns established TCP connections into edges from client to
// server. The server side is recognised by the port: it listens on it (or
// exposes it); the client's own end is an ephemeral port it does not listen on.
func (w world) observed() []model.Edge {
	var out []model.Edge
	for _, s := range w.svcs {
		c, ok := w.conns[s.ID]
		if !ok {
			continue
		}
		listening := portSet(c.Listening)
		seen := map[model.ServiceID]bool{}
		for _, conn := range c.Established {
			_, localPort, _ := splitAddr(conn.Local)
			if listening[localPort] {
				continue // we are the server on this connection
			}
			ip, port, ok := splitAddr(conn.Remote)
			if !ok || net.ParseIP(ip).IsLoopback() {
				continue
			}
			var to model.ServiceID
			via := ""
			if id, ok := w.byIP[s.Target+"|"+ip]; ok && w.serves(id, port) {
				to = id
			} else if w.gateways[s.Target+"|"+ip] {
				if ids := w.publisher(s, port); len(ids) == 1 {
					to, via = ids[0], " (published port)"
				}
			}
			if to == "" || to == s.ID || seen[to] {
				continue
			}
			seen[to] = true
			out = append(out, model.Edge{From: s.ID, To: to, Source: model.EdgeFromTCPObserved,
				Confidence: model.EdgeFromTCPObserved.DefaultConfidence(),
				Evidence: fmt.Sprintf("%s had an open connection to %s:%d%s (%s) at scan time",
					displayName(s), ip, port, via, displayName(w.byID[to]))})
		}
	}
	return out
}

// serves reports whether container id accepts connections on port.
func (w world) serves(id model.ServiceID, port uint16) bool {
	if c, ok := w.conns[id]; ok && len(c.Listening) > 0 {
		return portSet(c.Listening)[port]
	}
	if portSet(w.nets[id].ExposedPorts)[port] {
		return true
	}
	for _, p := range w.states[id].Ports {
		if p.ContainerPort == port {
			return true
		}
	}
	return false
}

// shared adds weak edges from services to backing services (databases,
// caches, brokers) on a common user-defined network, where no stronger edge
// between the two exists.
func (w world) shared(existing []model.Edge) []model.Edge {
	have := map[string]bool{}
	for _, e := range existing {
		have[string(e.From)+"|"+string(e.To)] = true
	}
	var out []model.Edge
	for _, s := range w.svcs {
		if backingTypes[s.Type] {
			continue
		}
		for _, a := range w.nets[s.ID].Networks {
			if defaultNetworks[a.Name] {
				continue
			}
			for _, id := range w.members[s.Target+"|"+a.Name] {
				to := w.byID[id]
				k := string(s.ID) + "|" + string(id)
				if id == s.ID || !backingTypes[to.Type] || have[k] {
					continue
				}
				have[k] = true
				out = append(out, model.Edge{From: s.ID, To: id, Source: model.EdgeFromNetwork,
					Confidence: model.EdgeFromNetwork.DefaultConfidence(),
					Evidence:   fmt.Sprintf("%s and %s (%s) share network %s", displayName(s), displayName(to), to.Type, a.Name)})
			}
		}
	}
	return out
}

func dedupe(edges []model.Edge) []model.Edge {
	seen := map[string]bool{}
	out := edges[:0]
	for _, e := range edges {
		k := string(e.From) + "|" + string(e.To) + "|" + string(e.Source)
		if e.From == e.To || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Source < b.Source
	})
	return out
}

func portSet(ps []uint16) map[uint16]bool {
	m := make(map[uint16]bool, len(ps))
	for _, p := range ps {
		m[p] = true
	}
	return m
}

func splitAddr(a string) (string, uint16, bool) {
	host, p, err := net.SplitHostPort(a)
	if err != nil {
		return "", 0, false
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return host, uint16(n), true
}

func hostPortText(host string, port uint16) string {
	if port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// workloadDependencies turns the Kubernetes provider's resolved env
// references (k8s.workload dependencies) into edges.
func workloadDependencies(byID map[model.ServiceID]model.Service, obs []model.Observation) []model.Edge {
	var out []model.Edge
	for _, o := range obs {
		if o.Kind != model.ObsK8sWorkload {
			continue
		}
		from, ok := byID[o.Service]
		if !ok {
			continue
		}
		var w model.K8sWorkload
		if o.Decode(&w) != nil {
			continue
		}
		for _, d := range w.Dependencies {
			if _, ok := byID[d.To]; !ok || d.To == from.ID {
				continue
			}
			out = append(out, model.Edge{From: from.ID, To: d.To, Source: model.EdgeFromEnvVar, Confidence: model.EdgeFromEnvVar.DefaultConfidence(),
				Evidence: fmt.Sprintf("%s %s points at %s (Service %s)", from.Name, d.Where, hostPortText(d.Host, d.Port), d.Via)})
		}
	}
	return out
}
