package model

import (
	"errors"
	"fmt"
)

// RedisAccess says how Causewalk logs in to the Redis services of a target.
// Without an entry Causewalk connects without a password, which is how
// Redis runs by default.
type RedisAccess struct {
	// Service is a container name, a Compose service name, or "*".
	Service string `json:"service" yaml:"service"`
	// User is an ACL user (Redis 6+); empty logs in with the password only.
	User string `json:"user,omitempty" yaml:"user,omitempty"`
	// Password is keyring://NAME (stored with `causewalk secret set NAME`).
	Password string `json:"password,omitempty" yaml:"password,omitempty"`
	// Port is the port Redis listens on inside the container (default 6379).
	Port uint16 `json:"port,omitempty" yaml:"port,omitempty"`
}

// DefaultRedisPort is the port Redis listens on unless configured.
const DefaultRedisPort = 6379

// Validate checks the access entry.
func (a RedisAccess) Validate() error {
	if a.Service == "" {
		return errors.New("redis: missing service (container name, compose service or \"*\")")
	}
	if a.Service != "*" {
		if err := ValidateName("service", a.Service); err != nil {
			return fmt.Errorf("redis: %w", err)
		}
	}
	if a.User != "" && !pgIdentPattern.MatchString(a.User) {
		return fmt.Errorf("redis %s: invalid user %q", a.Service, a.User)
	}
	if a.User != "" && a.Password == "" {
		return fmt.Errorf("redis %s: user %s needs a password", a.Service, a.User)
	}
	if a.Password != "" {
		if _, err := SecretRef(a.Password); err != nil {
			return fmt.Errorf("redis %s: %w", a.Service, err)
		}
	}
	return nil
}

// Redis observations (provider redis).
const (
	// ObsRedisStatus is a point-in-time view of a Redis server from INFO and
	// ACL LOG. Payload: RedisStatus.
	ObsRedisStatus = "redis.status"
)

// RedisStatus is what Causewalk read from a Redis (or Valkey) server.
// Counters (evicted keys, denied logins) are totals since the server started.
type RedisStatus struct {
	// Address is where Causewalk connected, from the target's point of view.
	Address string `json:"address"`
	// Version is redis_version (valkey_version for Valkey).
	Version string `json:"version"`
	// Mode is standalone, cluster or sentinel.
	Mode string `json:"mode,omitempty"`
	// Role is master or slave.
	Role          string `json:"role,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	// Loading is true while the dataset is being loaded from disk.
	Loading bool `json:"loading"`

	ConnectedClients    int   `json:"connected_clients"`
	BlockedClients      int   `json:"blocked_clients"`
	RejectedConnections int64 `json:"rejected_connections"`

	UsedMemory int64 `json:"used_memory"`
	// MaxMemory is 0 when no limit is set.
	MaxMemory       int64  `json:"max_memory"`
	MaxMemoryPolicy string `json:"max_memory_policy,omitempty"`
	EvictedKeys     int64  `json:"evicted_keys"`

	// RDBLastBgsaveStatus is ok or err.
	RDBLastBgsaveStatus     string `json:"rdb_last_bgsave_status,omitempty"`
	RDBChangesSinceLastSave int64  `json:"rdb_changes_since_last_save"`
	// RDBLastSaveAgeSeconds is the time since the last successful save, by
	// the server's clock; null when unknown.
	RDBLastSaveAgeSeconds *int64 `json:"rdb_last_save_age_seconds"`
	AOFEnabled            bool   `json:"aof_enabled"`
	// AOFLastWriteStatus and AOFLastBgrewriteStatus are ok or err.
	AOFLastWriteStatus     string `json:"aof_last_write_status,omitempty"`
	AOFLastBgrewriteStatus string `json:"aof_last_bgrewrite_status,omitempty"`

	// AuthDenied is acl_access_denied_auth (Redis 6.2+): failed logins since
	// start; null when the server does not report it.
	AuthDenied *int64 `json:"auth_denied"`
	// AuthFailures are the failed-login entries of ACL LOG; null when ACL LOG
	// could not be read (Redis < 6, or the user lacks the permission).
	AuthFailures []RedisAuthFailure `json:"auth_failures"`
}

// RedisAuthFailure is one ACL LOG entry with reason "auth": repeated failed
// logins of one user from one client are counted in one entry.
type RedisAuthFailure struct {
	Username string `json:"username"`
	// Client is the client's address (ip:port).
	Client string `json:"client,omitempty"`
	Count  int64  `json:"count"`
	// AgeSeconds is how long ago the latest attempt was.
	AgeSeconds float64 `json:"age_seconds"`
}
