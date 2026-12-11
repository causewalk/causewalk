package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/model"
)

// ContainerFacts decodes the docker observations providers that talk to a
// container's network service need: its state (running, published ports)
// and network (mode, IPs).
func ContainerFacts(obs []model.Observation) (map[model.ServiceID]model.ContainerState, map[model.ServiceID]model.ContainerNetwork) {
	state := map[model.ServiceID]model.ContainerState{}
	network := map[model.ServiceID]model.ContainerNetwork{}
	for _, o := range obs {
		switch o.Kind {
		case model.ObsContainerState:
			var v model.ContainerState
			if o.Decode(&v) == nil {
				state[o.Service] = v
			}
		case model.ObsContainerNetwork:
			var v model.ContainerNetwork
			if o.Decode(&v) == nil {
				network[o.Service] = v
			}
		}
	}
	return state, network
}

// ContainerAddrs lists the addresses a container's TCP port may be reached
// at from the target, most likely first: the host network, published ports,
// then the container's IPs (reachable from a Linux Docker host, not from
// Docker Desktop).
func ContainerAddrs(st model.ContainerState, nw model.ContainerNetwork, port uint16) []string {
	var out []string
	add := func(host string, p uint16) {
		a := net.JoinHostPort(host, strconv.Itoa(int(p)))
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if nw.Mode == "host" {
		add("127.0.0.1", port)
	}
	for _, m := range st.Ports {
		if m.ContainerPort != port || m.HostPort == 0 || (m.Protocol != "" && m.Protocol != "tcp") {
			continue
		}
		switch m.HostIP {
		case "", "0.0.0.0":
			add("127.0.0.1", m.HostPort)
		case "::":
			add("::1", m.HostPort)
		default:
			add(m.HostIP, m.HostPort)
		}
	}
	for _, n := range nw.Networks {
		if n.IP != "" {
			add(n.IP, port)
		}
	}
	return out
}

// UnreachableError means none of the candidate addresses answered.
type UnreachableError struct {
	Service string
	Err     error
}

func (e *UnreachableError) Error() string { return "cannot reach " + e.Service + ": " + e.Err.Error() }
func (e *UnreachableError) Unwrap() error { return e.Err }

// FirstReachable dials the addresses in order through d (an SSH channel for
// remote targets), each with its own timeout, and returns the first
// connection and its address.
func FirstReachable(ctx context.Context, d connection.Dialer, service string, addrs []string, timeout time.Duration) (net.Conn, string, error) {
	var errs []error
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		nc, err := d.DialContext(dctx, "tcp", a)
		cancel()
		if err == nil {
			return nc, a, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", a, err))
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no address"))
	}
	return nil, "", &UnreachableError{Service: service, Err: errors.Join(errs...)}
}

// DeclaredAddr returns the address of a service declared in the target's
// services list (kind endpoint) and whether to measure it: not when the
// endpoint provider found it unreachable, as its detector reports that.
func DeclaredAddr(t model.Target, s model.Service, obs []model.Observation) (string, bool) {
	if s.Kind != model.KindEndpoint {
		return "", false
	}
	i := slices.IndexFunc(t.Services, func(sp model.ServiceSpec) bool { return sp.Name == s.Name })
	if i < 0 || t.Services[i].Address == "" {
		return "", false
	}
	for _, o := range obs {
		if o.Kind == model.ObsEndpointCheck && o.Service == s.ID {
			var c model.EndpointCheck
			if err := o.Decode(&c); err == nil && !c.Reachable {
				return "", false
			}
		}
	}
	return t.Services[i].Address, true
}
