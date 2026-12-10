package discovery

import (
	"context"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/connection"
	"github.com/stackdoctor/stackdoctor/internal/model"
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
