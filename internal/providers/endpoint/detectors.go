package endpoint

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Detectors returns the endpoint provider's detectors. They read the
// endpoint.check observation of declared services.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{Unreachable{}, HTTPUnhealthy{}}
}

const source = "builtin:go/internal/providers/endpoint/detectors.go"

func checks(s *diagnostics.Snapshot) []model.ServiceID {
	ids := make([]model.ServiceID, 0, len(s.Endpoint))
	for id := range s.Endpoint {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func where(c model.EndpointCheck) string {
	if c.URL != "" {
		return c.URL
	}
	return c.Address
}

func port(c model.EndpointCheck) string {
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err != nil {
			return ""
		}
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	_, p, _ := net.SplitHostPort(c.Address)
	return p
}

// ---------------------------------------------------------------------------

// Unreachable reports a declared service that did not accept a connection.
type Unreachable struct{}

// Info implements diagnostics.Detector.
func (Unreachable) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "endpoint.unreachable", Name: "Declared service not reachable",
		Description: "A service declared with `causewalk service add` did not accept a TCP connection, or gave " +
			"no HTTP response, from the target: it is not running, listens on another address or port, " +
			"or a firewall drops the connection.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		ServiceType: model.EndpointTypes, Tags: []string{"endpoint", "network", "availability"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d Unreachable) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range checks(s) {
		o := s.Endpoint[id]
		c := o.Data
		if c.Reachable {
			continue
		}
		what := "TCP connect to " + c.Address
		if c.Type == model.EndpointHTTP {
			what = "GET " + c.URL
		}
		ev := []model.Evidence{{Service: id, Source: "check", At: o.At,
			Text: fmt.Sprintf("%s from the target failed after %d ms: %s", what, c.LatencyMS, c.Error)}}
		rec := []model.Step{
			{Text: "Check on the target that the service is running (systemctl status, or the process list)."},
			{Text: "Check that it listens on the declared address and port; a service bound to 127.0.0.1 is not reachable on other addresses.",
				Command: "ss -ltnp | grep ':" + port(c) + "'"},
		}
		switch {
		case strings.Contains(c.Error, "connection refused"):
			rec = append(rec, model.Step{Text: "\"connection refused\" means the host answered but nothing listens on that port: the service is down or uses another port."})
		case c.Error == "timeout":
			rec = append(rec, model.Step{Text: "A timeout usually means a firewall drops the connection or the host is down; check firewall rules (iptables/nft, security groups) between the target and the service."})
		case strings.Contains(c.Error, "TLS"):
			rec = append(rec, model.Step{Text: "The connection failed during TLS: check the certificate, or set tls_skip_verify for a self-signed internal service."})
		}
		out = append(out, model.Finding{
			ID: model.FindingID(info.ID, []model.ServiceID{id}), RuleID: info.ID,
			Title:    "Service not reachable",
			Severity: info.Severity, Confidence: info.Confidence, Role: info.Role, Services: []model.ServiceID{id},
			Evidence: ev, Recommendation: rec,
			Verification: []model.Step{{Text: "The next scan reaches " + where(c) + "."}},
		})
	}
	return out
}

// ---------------------------------------------------------------------------

// HTTPUnhealthy reports an HTTP endpoint whose status is not the expected one.
type HTTPUnhealthy struct{}

// Info implements diagnostics.Detector.
func (HTTPUnhealthy) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "endpoint.http-unhealthy", Name: "HTTP endpoint unhealthy",
		Description: "A declared HTTP endpoint answered with a status outside the expected ones (default 200–399). " +
			"5xx from a health endpoint is an error and often a symptom of a dependency the application cannot reach; " +
			"4xx is a warning and usually means a wrong URL or an endpoint that needs authentication.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		ServiceType: []string{model.EndpointHTTP}, Tags: []string{"endpoint", "http", "health"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d HTTPUnhealthy) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range checks(s) {
		o := s.Endpoint[id]
		c := o.Data
		if !c.Reachable || c.HTTP == nil || c.HTTP.Healthy() {
			continue
		}
		h := c.HTTP
		sev := model.SeverityError
		if h.Status < 500 {
			sev = model.SeverityWarning
		}
		expect := "200–399"
		if len(h.ExpectStatus) > 0 {
			parts := make([]string, len(h.ExpectStatus))
			for i, c := range h.ExpectStatus {
				parts[i] = strconv.Itoa(c)
			}
			expect = strings.Join(parts, ", ")
		}
		text := fmt.Sprintf("GET %s answered %d (expected %s) in %d ms", c.URL, h.Status, expect, c.LatencyMS)
		if h.Body != "" {
			text += "; body: " + h.Body
		}
		ev := []model.Evidence{{Service: id, Source: "check", At: o.At, Text: text}}
		var rec []model.Step
		switch {
		case h.Status == 502 || h.Status == 504:
			rec = []model.Step{
				{Text: fmt.Sprintf("%d comes from a reverse proxy or load balancer (the body names it, e.g. nginx): the application behind it is down, not listening where the proxy expects, or too slow.", h.Status)},
				{Text: "Find the upstream in the proxy's configuration and check that it is running and reachable from the proxy.",
					Command: "nginx -T 2>/dev/null | grep -nE 'proxy_pass|upstream|server '"},
				{Text: "Read the proxy's error log for the failing upstream address (connect() failed, upstream timed out).",
					Command: "tail -n 50 /var/log/nginx/error.log"},
			}
		case h.Status >= 500:
			rec = []model.Step{
				{Text: "Read the response body above: health endpoints (Spring Boot actuator, ASP.NET health checks…) usually name the failing component, often a database or cache."},
				{Text: "Read the application's log around the time of the check for the error behind the status."},
				{Text: "Check the dependencies the application needs; findings on those services are listed above and usually explain this one."},
			}
		default:
			rec = []model.Step{
				{Text: "Open the URL from the target and check that it is the health endpoint (a 404 means a wrong path)."},
				{Text: "401/403 means the endpoint needs authentication, which Causewalk does not send: declare an unauthenticated health URL, or add the status with expect_status if it means healthy here."},
			}
		}
		out = append(out, model.Finding{
			ID: model.FindingID(info.ID, []model.ServiceID{id}), RuleID: info.ID,
			Title:    fmt.Sprintf("HTTP endpoint answers %d", h.Status),
			Severity: sev, Confidence: info.Confidence, Role: info.Role, Services: []model.ServiceID{id},
			Evidence: ev, Recommendation: rec,
			Verification: []model.Step{{Text: "The next scan gets " + expect + " from " + c.URL + "."}},
		})
	}
	return out
}
