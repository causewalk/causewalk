// Package endpoint implements the endpoint provider: services declared on a
// target (PostgreSQL or Redis on a host, HTTP health endpoints), which
// nothing can discover by itself.
package endpoint

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// Name is the provider name.
const Name = "endpoint"

// Limits of one check.
const (
	bodyLimit = 4096
	bodyKeep  = 300
)

// Provider turns a target's services list into services (Discover) and
// checks that each answers (Collect): a TCP connect for postgres and redis,
// whose providers then look inside, and one GET for http.
type Provider struct {
	now     func() time.Time
	timeout time.Duration
}

// New returns the provider.
func New(now func() time.Time) *Provider { return &Provider{now: now, timeout: 5 * time.Second} }

var (
	_ discovery.Provider   = (*Provider)(nil)
	_ discovery.Discoverer = (*Provider)(nil)
	_ discovery.Collector  = (*Provider)(nil)
)

// Name implements discovery.Provider.
func (*Provider) Name() string { return Name }

// Applies implements discovery.Provider.
func (*Provider) Applies(_ context.Context, t model.Target, _ connection.Conn) (bool, []model.CapabilityGap, error) {
	return len(t.Services) > 0, nil, nil
}

// Discover implements discovery.Discoverer.
func (*Provider) Discover(_ context.Context, t model.Target, _ connection.Conn) ([]model.Service, []model.CapabilityGap, error) {
	out := make([]model.Service, 0, len(t.Services))
	for _, s := range t.Services {
		id, err := s.ID(t.Name)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, model.Service{ID: id, Target: t.Name, Name: s.Name, Kind: model.KindEndpoint, Type: s.Type, TypeSource: model.TypeFromUser})
	}
	return out, nil, nil
}

// Collect implements discovery.Collector.
func (p *Provider) Collect(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, opt discovery.CollectOptions) ([]model.Observation, []model.CapabilityGap, error) {
	specs := map[string]model.ServiceSpec{}
	for _, s := range t.Services {
		specs[s.Name] = s
	}
	var out []model.Observation
	var gaps []model.CapabilityGap
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(opt.Concurrency, 1))
	for _, svc := range svcs {
		spec, ok := specs[svc.Name]
		if !ok || svc.Kind != model.KindEndpoint {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var res model.EndpointCheck
			if spec.Type == model.EndpointHTTP {
				res = p.checkHTTP(ctx, c, spec)
			} else {
				res = p.checkTCP(ctx, c, spec)
			}
			o, err := model.NewObservation(t.Name, Name, model.ObsEndpointCheck, svc.ID, p.now(), res)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				gaps = append(gaps, model.CapabilityGap{Target: t.Name, Provider: Name, Check: model.ObsEndpointCheck, Reason: err.Error()})
				return
			}
			out = append(out, o)
		}()
	}
	wg.Wait()
	slices.SortFunc(out, func(a, b model.Observation) int { return strings.Compare(string(a.Service), string(b.Service)) })
	return out, gaps, nil
}

func (p *Provider) checkTCP(ctx context.Context, c connection.Dialer, s model.ServiceSpec) model.EndpointCheck {
	res := model.EndpointCheck{Type: s.Type, Address: s.Address}
	dctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	start := time.Now()
	nc, err := c.DialContext(dctx, "tcp", s.Address)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = describe(err)
		return res
	}
	_ = nc.Close()
	res.Reachable = true
	return res
}

// checkHTTP sends one GET without credentials, cookies or redirects, through
// the target's dialer (so the URL is resolved and reached from the target),
// ignoring proxy settings of this machine.
func (p *Provider) checkHTTP(ctx context.Context, c connection.Dialer, s model.ServiceSpec) model.EndpointCheck {
	res := model.EndpointCheck{Type: s.Type, URL: s.URL}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         c.DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: s.TLSSkipVerify, MinVersion: tls.VersionTLS12}, //nolint:gosec // opt-in per service for self-signed internal endpoints
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: p.timeout,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       2 * p.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "causewalk")
	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = describe(err)
		return res
	}
	defer resp.Body.Close()
	res.Reachable = true
	h := &model.HTTPResult{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), ExpectStatus: s.ExpectStatus}
	if textual(h.ContentType) {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
		h.Body = snippet(b)
	}
	res.HTTP = h
	return res
}

func textual(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") || strings.Contains(ct, "xml")
}

// snippet keeps the start of a body on one line, cut at a rune boundary.
func snippet(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) <= bodyKeep {
		return s
	}
	s = s[:bodyKeep]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// describe shortens network errors to what a person needs: "connection
// refused", "timeout", "x509: …".
func describe(err error) string {
	// Over SSH the remote side's error arrives as text:
	// ssh: rejected: connect failed ("Connection refused").
	var ne net.Error
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout(), strings.Contains(msg, "timed out"):
		return "timeout"
	case strings.Contains(msg, "connection refused"):
		return "connection refused"
	case strings.Contains(msg, "no route to host"):
		return "no route to host"
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return fmt.Sprintf("TLS certificate not trusted: %v (set tls_skip_verify for a self-signed internal service)", ce.Err)
	}
	return err.Error()
}
