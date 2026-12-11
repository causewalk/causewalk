package model

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Endpoint types a target's services list may declare.
const (
	EndpointPostgres = "postgres"
	EndpointRedis    = "redis"
	EndpointHTTP     = "http"
)

// EndpointTypes lists the supported endpoint types.
var EndpointTypes = []string{EndpointPostgres, EndpointRedis, EndpointHTTP}

// ServiceSpec declares a service that is not a container: a PostgreSQL or
// Redis server installed on a host, or an HTTP health endpoint. Addresses
// are seen from the target (over SSH for remote targets), so 127.0.0.1
// means the target itself.
type ServiceSpec struct {
	Name string `json:"name" yaml:"name"`
	// Type is postgres, redis or http.
	Type string `json:"type" yaml:"type"`
	// Address is host:port (postgres, redis).
	Address string `json:"address,omitempty" yaml:"address,omitempty"`
	// URL is an http:// or https:// URL to GET (http).
	URL string `json:"url,omitempty" yaml:"url,omitempty"`
	// ExpectStatus lists the HTTP status codes that mean healthy; default 200–399.
	ExpectStatus []int `json:"expect_status,omitempty" yaml:"expect_status,omitempty"`
	// TLSSkipVerify accepts any certificate (self-signed internal services).
	TLSSkipVerify bool `json:"tls_skip_verify,omitempty" yaml:"tls_skip_verify,omitempty"`
}

// ID returns the service ID of the spec on a target.
func (s ServiceSpec) ID(target string) (ServiceID, error) {
	return NewServiceID(target, KindEndpoint, s.Name)
}

// Validate checks the spec.
func (s ServiceSpec) Validate() error {
	if err := ValidateName("service", s.Name); err != nil {
		return err
	}
	if !slices.Contains(EndpointTypes, s.Type) {
		return fmt.Errorf("service %s: type %q: want %s", s.Name, s.Type, strings.Join(EndpointTypes, ", "))
	}
	switch s.Type {
	case EndpointPostgres, EndpointRedis:
		if s.URL != "" || len(s.ExpectStatus) > 0 || s.TLSSkipVerify {
			return fmt.Errorf("service %s: url, expect_status and tls_skip_verify are for http services", s.Name)
		}
		if err := validateHostPort(s.Address); err != nil {
			return fmt.Errorf("service %s: address %q: %w", s.Name, s.Address, err)
		}
	case EndpointHTTP:
		if s.Address != "" {
			return fmt.Errorf("service %s: http services use url, not address", s.Name)
		}
		if err := validateHTTPURL(s.URL); err != nil {
			return fmt.Errorf("service %s: url %q: %w", s.Name, s.URL, err)
		}
		for _, c := range s.ExpectStatus {
			if c < 100 || c > 599 {
				return fmt.Errorf("service %s: expect_status %d is not an HTTP status", s.Name, c)
			}
		}
	}
	return nil
}

func validateHostPort(a string) error {
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return errors.New("want host:port, e.g. 127.0.0.1:5432")
	}
	if host == "" || strings.ContainsAny(host, " /@") {
		return errors.New("invalid host")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return errors.New("invalid port")
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("not a URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("want http:// or https://")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("missing host")
	}
	if u.User != nil {
		return errors.New("credentials in URLs are not allowed (Causewalk sends no authentication)")
	}
	if u.Fragment != "" {
		return errors.New("remove the #fragment")
	}
	return nil
}

// Endpoint observations (provider endpoint).
const (
	// ObsEndpointCheck is the result of checking a declared service: a TCP
	// connect (postgres, redis) or an HTTP GET (http). Payload: EndpointCheck.
	ObsEndpointCheck = "endpoint.check"
)

// EndpointCheck is the result of reaching a declared service.
type EndpointCheck struct {
	// Type is postgres, redis or http.
	Type    string `json:"type"`
	Address string `json:"address,omitempty"`
	URL     string `json:"url,omitempty"`
	// Reachable is false when no connection (or no HTTP response) could be had.
	Reachable bool `json:"reachable"`
	// Error says why it was not reachable, e.g. "connection refused".
	Error string `json:"error,omitempty"`
	// LatencyMS is how long the connect or request took.
	LatencyMS int64       `json:"latency_ms"`
	HTTP      *HTTPResult `json:"http,omitempty"`
}

// HTTPResult is the response to an HTTP check.
type HTTPResult struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	// ExpectStatus are the codes that mean healthy; empty means 200–399.
	ExpectStatus []int `json:"expect_status,omitempty"`
	// Body is the start of the response body (at most 300 characters, text only), redacted.
	Body string `json:"body,omitempty"`
}

// Healthy reports whether the status is one of the expected codes.
func (h HTTPResult) Healthy() bool {
	if len(h.ExpectStatus) == 0 {
		return h.Status >= 200 && h.Status < 400
	}
	return slices.Contains(h.ExpectStatus, h.Status)
}
