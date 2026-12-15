package discovery

import (
	"context"
	"errors"
	"time"

	"github.com/causewalk/causewalk/internal/connection"
	"github.com/causewalk/causewalk/internal/model"
)

// Provider is a pluggable module for one technology (Docker, Linux, Postgres…).
// A provider implements Provider plus any of the optional interfaces below.
type Provider interface {
	Name() string
	// Applies reports whether the provider is usable on the target. A non-nil error
	// means the provider should have applied but could not connect; the engine
	// records it as a TargetError. Gaps are reported either way.
	Applies(ctx context.Context, t model.Target, c connection.Conn) (bool, []model.CapabilityGap, error)
}

// Discoverer finds services on a target.
type Discoverer interface {
	Discover(ctx context.Context, t model.Target, c connection.Conn) ([]model.Service, []model.CapabilityGap, error)
}

// CollectOptions bound what collectors gather.
type CollectOptions struct {
	// Concurrency limits parallel requests per target.
	Concurrency int
	// Window is how far back logs and events are collected.
	Window time.Duration
	// LogTail caps log lines per service; 0 disables log collection.
	LogTail int
	// Config adds configuration observations (container.config) for
	// snapshots and diffs.
	Config bool
}

// Collector gathers observations about discovered services (and the host).
type Collector interface {
	Collect(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, opt CollectOptions) ([]model.Observation, []model.CapabilityGap, error)
}

// LogFollower streams the log lines a service writes from now on, for the
// TUI's live log view. FollowLogs blocks until ctx is cancelled (a normal end,
// returning nil) or the stream ends, and calls emit for every line, unredacted:
// the engine redacts. It returns ErrFollowUnsupported for a service whose logs
// it cannot follow. Following is reading, like every other provider call.
type LogFollower interface {
	FollowLogs(ctx context.Context, t model.Target, c connection.Conn, svc model.Service, emit func(model.LogLine)) error
}

// ErrFollowUnsupported means a provider cannot follow the logs of a service.
var ErrFollowUnsupported = errors.New("live logs are not available for this service")

// Enricher collects observations about services other providers discovered,
// e.g. the postgres provider measures PostgreSQL containers found by docker.
// The engine calls it once per target after every provider's Discover and
// Collect, with all services and observations of that target so far.
type Enricher interface {
	Enrich(ctx context.Context, t model.Target, c connection.Conn, svcs []model.Service, obs []model.Observation, opt CollectOptions) ([]model.Observation, []model.CapabilityGap, error)
}
