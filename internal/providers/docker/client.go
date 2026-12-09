package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
)

// maxResponseBytes bounds every Docker API response we read.
const maxResponseBytes = 32 << 20

// ErrDaemonUnreachable means nothing is listening on the Docker endpoint.
var ErrDaemonUnreachable = errors.New("docker daemon is not reachable")

// ErrPermissionDenied means the socket exists but the user may not use it.
var ErrPermissionDenied = errors.New("permission denied on docker socket")

// APIError is a non-200 response from the Docker API.
type APIError struct {
	Path       string
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("docker GET %s: %d %s: %s", e.Path, e.StatusCode, http.StatusText(e.StatusCode), e.Message)
}

// Client is a deliberately minimal, read-only Docker Engine API client.
//
// It can only issue GET requests: there is no code path that could start,
// stop or modify anything. This enforces invariant #1 of AGENTS.md by
// construction instead of by convention.
type Client struct {
	http       *http.Client
	apiVersion string // negotiated, e.g. "1.47"
}

// NewClient returns a client that reaches the daemon at endpoint through dialer.
func NewClient(dialer connection.Dialer, endpoint connection.DockerEndpoint) (*Client, error) {
	network, address, err := endpoint.Network()
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		MaxIdleConns:          4,
		MaxConnsPerHost:       4, // bounds SSH channels per target too
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	return &Client{http: &http.Client{Transport: transport}}, nil
}

// Close releases idle connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// Ping checks the daemon and negotiates the API version to use.
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.do(ctx, "/_ping", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker ping: unexpected status %s", resp.Status)
	}
	c.apiVersion = resp.Header.Get("Api-Version")
	return nil
}

// Version returns daemon version information.
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v Version
	return v, c.getJSON(ctx, "/version", nil, &v)
}

// ContainerList lists containers. all includes stopped ones.
func (c *Client) ContainerList(ctx context.Context, all bool) ([]ContainerSummary, error) {
	q := url.Values{}
	if all {
		q.Set("all", "1")
	}
	var out []ContainerSummary
	return out, c.getJSON(ctx, "/containers/json", q, &out)
}

// ContainerInspect returns low-level information about a container.
func (c *Client) ContainerInspect(ctx context.Context, id string) (ContainerJSON, error) {
	var out ContainerJSON
	if id == "" || strings.ContainsAny(id, "/?#") {
		return out, fmt.Errorf("invalid container id %q", id)
	}
	return out, c.getJSON(ctx, "/containers/"+id+"/json", nil, &out)
}

// ContainerArchive returns a tar stream of path inside the container (GET
// /containers/{id}/archive). It only reads: Docker's write counterpart is PUT.
// At most limit bytes are readable; the caller closes the stream.
func (c *Client) ContainerArchive(ctx context.Context, id, path string, limit int64) (io.ReadCloser, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return nil, fmt.Errorf("invalid container id %q", id)
	}
	p := "/containers/" + id + "/archive"
	resp, err := c.do(ctx, c.versioned(p), url.Values{"path": {path}})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		var apiErr struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&apiErr)
		return nil, &APIError{Path: p, StatusCode: resp.StatusCode, Message: apiErr.Message}
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, limit), resp.Body}, nil
}

func (c *Client) getJSON(ctx context.Context, path string, q url.Values, out any) error {
	resp, err := c.do(ctx, c.versioned(path), q)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, maxResponseBytes)
	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(body).Decode(&apiErr)
		return &APIError{Path: path, StatusCode: resp.StatusCode, Message: apiErr.Message}
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return fmt.Errorf("docker GET %s: decode response: %w", path, err)
	}
	return nil
}

func (c *Client) versioned(path string) string {
	if c.apiVersion == "" {
		return path
	}
	return "/v" + c.apiVersion + path
}

// do is the only place that sends requests, and it only sends GET.
func (c *Client) do(ctx context.Context, path string, q url.Values) (*http.Response, error) {
	u := url.URL{Scheme: "http", Host: "docker", Path: path, RawQuery: q.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, classifyDialError(err)
	}
	return resp, nil
}

func classifyDialError(err error) error {
	switch {
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w: %w", ErrDaemonUnreachable, err)
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM),
		// over SSH the remote error only arrives as text
		strings.Contains(strings.ToLower(err.Error()), "permission denied"):
		return fmt.Errorf("%w: %w", ErrPermissionDenied, err)
	default:
		return err
	}
}
