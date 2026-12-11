// Command causewalk-plugin-memcached is an example Causewalk plugin: it reads
// the statistics of memcached containers and reports when connections are
// refused at the connection limit or items are evicted for lack of memory.
//
// It talks to memcached only through the host (sdk.Host.Dial on the port
// declared in plugin.yaml) and sends only the read-only `stats` command.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/causewalk/causewalk/pkg/sdk"
)

const port = 11211

func main() {
	if err := sdk.Serve(sdk.Info{Name: "memcached", Version: "0.1.0"}, sdk.EnrichFunc(enrich)); err != nil {
		fmt.Fprintln(os.Stderr, "memcached plugin:", err)
		os.Exit(1)
	}
}

// Stats is the memcached.stats observation: the counters the checks use.
type Stats struct {
	CurrConnections   int64  `json:"curr_connections"`
	MaxConnections    int64  `json:"max_connections"`
	ListenDisabledNum int64  `json:"listen_disabled_num"`
	RejectedConns     int64  `json:"rejected_connections"`
	Evictions         int64  `json:"evictions"`
	Bytes             int64  `json:"bytes"`
	LimitMaxBytes     int64  `json:"limit_maxbytes"`
	Version           string `json:"version,omitempty"`
}

// isMemcached matches containers of the official and common images.
func isMemcached(s sdk.Service) bool {
	if s.Kind != "container" {
		return false
	}
	if s.Type == "memcached" {
		return true
	}
	img := s.Image
	if i := strings.LastIndex(img, "/"); i >= 0 {
		img = img[i+1:]
	}
	img, _, _ = strings.Cut(img, ":")
	img, _, _ = strings.Cut(img, "@")
	return img == "memcached"
}

// running is whether docker reported the container as running; a stopped
// container has no stats to read.
func running(p sdk.EnrichParams, id string) bool {
	for _, o := range p.Observations {
		if o.Service != id || o.Kind != "container.state" {
			continue
		}
		var st struct {
			Running bool `json:"running"`
		}
		return o.Decode(&st) == nil && st.Running
	}
	return false
}

func enrich(ctx context.Context, h sdk.Host, p sdk.EnrichParams) (sdk.EnrichResult, error) {
	var res sdk.EnrichResult
	for _, s := range p.Services {
		if !isMemcached(s) || !running(p, s.ID) {
			continue
		}
		st, err := readStats(ctx, h, s.ID)
		if err != nil {
			res.Gaps = append(res.Gaps, sdk.Gap{Service: s.ID, Check: "memcached.stats", Reason: err.Error()})
			continue
		}
		o, err := sdk.NewObservation(s.ID, "memcached.stats", p.Now, st)
		if err != nil {
			return res, err
		}
		res.Observations = append(res.Observations, o)
		for _, f := range check(st) {
			fo, err := sdk.FindingObservation(s.ID, p.Now, f)
			if err != nil {
				return res, err
			}
			res.Observations = append(res.Observations, fo)
		}
	}
	return res, nil
}

func readStats(ctx context.Context, h sdk.Host, service string) (Stats, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := h.Dial(dctx, service, port)
	if err != nil {
		return Stats{}, fmt.Errorf("connect to port %d: %w", port, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("stats\r\n")); err != nil {
		return Stats{}, fmt.Errorf("send stats: %w", err)
	}
	return parseStats(bufio.NewReader(c))
}

// parseStats reads "STAT <name> <value>" lines up to "END".
func parseStats(r *bufio.Reader) (Stats, error) {
	var st Stats
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return st, fmt.Errorf("read stats: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "END" {
			return st, nil
		}
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != "STAT" {
			if strings.HasPrefix(line, "ERROR") || strings.HasPrefix(line, "SERVER_ERROR") || strings.HasPrefix(line, "CLIENT_ERROR") {
				return st, fmt.Errorf("memcached answered %q", line)
			}
			continue
		}
		n, _ := strconv.ParseInt(f[2], 10, 64)
		switch f[1] {
		case "curr_connections":
			st.CurrConnections = n
		case "max_connections":
			st.MaxConnections = n
		case "listen_disabled_num":
			st.ListenDisabledNum = n
		case "rejected_connections":
			st.RejectedConns = n
		case "evictions":
			st.Evictions = n
		case "bytes":
			st.Bytes = n
		case "limit_maxbytes":
			st.LimitMaxBytes = n
		case "version":
			st.Version = f[2]
		}
	}
}

// check turns stats into findings.
func check(st Stats) []sdk.Finding {
	var out []sdk.Finding
	if st.ListenDisabledNum > 0 || st.RejectedConns > 0 {
		out = append(out, sdk.Finding{
			RuleID: "memcached.connection-limit", Title: "memcached refuses connections at its connection limit",
			Severity: sdk.SeverityError, Confidence: sdk.ConfidenceHigh, Role: sdk.RoleCause,
			Evidence: []sdk.Evidence{
				{Source: "metrics", Text: fmt.Sprintf("listen_disabled_num %d, rejected_connections %d: memcached stopped accepting connections because it reached max_connections", st.ListenDisabledNum, st.RejectedConns)},
				{Source: "metrics", Text: fmt.Sprintf("curr_connections %d of max_connections %d", st.CurrConnections, st.MaxConnections)},
			},
			Recommendation: []sdk.Step{
				{Text: "Check which clients hold the connections; a client that opens a connection per request without pooling exhausts the limit."},
				{Text: "If the load is legitimate, raise the limit with the -c option (e.g. -c 4096) in the container command and recreate the container in a maintenance window; memcached loses its cache on restart."},
			},
			Verification: []sdk.Step{{Text: "listen_disabled_num stops increasing and clients no longer report connection errors."}},
		})
	} else if st.MaxConnections > 0 && st.CurrConnections*10 >= st.MaxConnections*9 {
		out = append(out, sdk.Finding{
			RuleID: "memcached.connections-near-limit", Title: "memcached is close to its connection limit",
			Severity: sdk.SeverityWarning, Confidence: sdk.ConfidenceMedium, Role: sdk.RoleCause,
			Evidence: []sdk.Evidence{{Source: "metrics", Text: fmt.Sprintf("curr_connections %d of max_connections %d", st.CurrConnections, st.MaxConnections)}},
			Recommendation: []sdk.Step{
				{Text: "Check client connection pooling before raising the limit (-c)."},
			},
		})
	}
	if st.Evictions > 0 && st.LimitMaxBytes > 0 && st.Bytes*10 >= st.LimitMaxBytes*9 {
		out = append(out, sdk.Finding{
			RuleID: "memcached.evictions", Title: "memcached evicts items for lack of memory",
			Severity: sdk.SeverityWarning, Confidence: sdk.ConfidenceMedium, Role: sdk.RoleEither,
			Evidence: []sdk.Evidence{{Source: "metrics", Text: fmt.Sprintf("evictions %d; bytes %d of limit_maxbytes %d", st.Evictions, st.Bytes, st.LimitMaxBytes)}},
			Recommendation: []sdk.Step{
				{Text: "Evictions lower the hit rate and increase load on the backing database; check the hit rate (get_hits / cmd_get)."},
				{Text: "If the working set does not fit, raise the memory limit with -m (and the container's memory limit) in a maintenance window."},
			},
		})
	}
	return out
}
