package model

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// PostgresAccess says how Causewalk logs in to the PostgreSQL services of a
// target. It never holds a password, only a reference to the OS keyring.
type PostgresAccess struct {
	// Service is a container name, a Compose service name, or "*" for every
	// PostgreSQL service of the target without a more specific entry.
	Service string `json:"service" yaml:"service"`
	// User is the role to log in as; a role with pg_monitor is recommended.
	User string `json:"user" yaml:"user"`
	// Database to connect to (default postgres).
	Database string `json:"database,omitempty" yaml:"database,omitempty"`
	// Password is keyring://NAME (stored with `causewalk secret set NAME`),
	// or empty when the server needs no password for this role.
	Password string `json:"password,omitempty" yaml:"password,omitempty"`
	// SSLMode is disable, allow, prefer (default) or require, as in libpq.
	SSLMode string `json:"sslmode,omitempty" yaml:"sslmode,omitempty"`
	// Port is the port PostgreSQL listens on inside the container (default 5432).
	Port uint16 `json:"port,omitempty" yaml:"port,omitempty"`
}

// DefaultPostgresPort is the port PostgreSQL listens on unless configured.
const DefaultPostgresPort = 5432

// pgIdentPattern limits role and database names to plain identifiers, which
// keeps them safe in a libpq connection string without quoting.
var pgIdentPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,62}$`)

const keyringScheme = "keyring://"

// SecretRef returns the keyring entry name of a keyring://NAME reference.
func SecretRef(ref string) (string, error) {
	name, ok := strings.CutPrefix(ref, keyringScheme)
	if !ok {
		return "", fmt.Errorf("password must be %sNAME (never the password itself)", keyringScheme)
	}
	if err := ValidateName("secret", name); err != nil {
		return "", err
	}
	return name, nil
}

// Validate checks the access entry.
func (a PostgresAccess) Validate() error {
	if a.Service == "" {
		return errors.New("postgres: missing service (container name, compose service or \"*\")")
	}
	if a.Service != "*" {
		if err := ValidateName("service", a.Service); err != nil {
			return fmt.Errorf("postgres: %w", err)
		}
	}
	if !pgIdentPattern.MatchString(a.User) {
		return fmt.Errorf("postgres %s: invalid user %q", a.Service, a.User)
	}
	if a.Database != "" && !pgIdentPattern.MatchString(a.Database) {
		return fmt.Errorf("postgres %s: invalid database %q", a.Service, a.Database)
	}
	if a.Password != "" {
		if _, err := SecretRef(a.Password); err != nil {
			return fmt.Errorf("postgres %s: %w", a.Service, err)
		}
	}
	switch a.SSLMode {
	case "", "disable", "allow", "prefer", "require":
	default:
		return fmt.Errorf("postgres %s: sslmode %q: want disable, allow, prefer or require", a.Service, a.SSLMode)
	}
	return nil
}

// PostgreSQL observations (provider postgres).
const (
	// ObsPostgresStatus is a point-in-time view of a PostgreSQL server:
	// connections, long-running and blocked sessions, replication. Payload: PostgresStatus.
	ObsPostgresStatus = "postgres.status"
)

// PostgresStatus is what Causewalk read from PostgreSQL's statistics views.
// Durations are computed by the server (now() minus a start time), so they do
// not depend on the clock of the machine running Causewalk.
type PostgresStatus struct {
	// Address is where Causewalk connected, from the target's point of view.
	Address string `json:"address"`
	User    string `json:"user"`
	// Version is server_version, e.g. "16.4".
	Version    string `json:"version"`
	VersionNum int    `json:"version_num"`
	// InRecovery is true on a standby.
	InRecovery     bool `json:"in_recovery"`
	MaxConnections int  `json:"max_connections"`
	// ReservedConnections are slots only superusers (and, from PostgreSQL 16,
	// pg_use_reserved_connections) may use.
	ReservedConnections int `json:"reserved_connections"`
	// Connections counts client sessions by state (active, idle, idle in
	// transaction, …); "unknown" when the role may not see the state.
	Connections map[string]int `json:"connections"`
	// TopClients are the users/applications/addresses with the most sessions, at most 5.
	TopClients []PostgresClientCount `json:"top_clients,omitempty"`
	// AllStatsVisible is false when the role cannot see other roles' sessions
	// (grant pg_monitor to fix); sessions and queries are then incomplete.
	AllStatsVisible bool `json:"all_stats_visible"`
	// Sessions are blocked sessions, their blockers, and non-idle sessions
	// whose transaction or query is older than 30 seconds; oldest first, at most 25.
	Sessions    []PostgresSession    `json:"sessions"`
	Replication *PostgresReplication `json:"replication,omitempty"`
}

// PostgresClientCount is a number of sessions from one user, application and address.
type PostgresClientCount struct {
	User        string `json:"user"`
	Application string `json:"application,omitempty"`
	Client      string `json:"client,omitempty"`
	Count       int    `json:"count"`
}

// PostgresSession is one row of pg_stat_activity.
type PostgresSession struct {
	PID         int    `json:"pid"`
	User        string `json:"user,omitempty"`
	Application string `json:"application,omitempty"`
	// Client is the client address; empty for Unix sockets or hidden rows.
	Client string `json:"client,omitempty"`
	State  string `json:"state"`
	// QuerySeconds, XactSeconds and StateSeconds are the ages of the current
	// query, transaction and state; 0 when not applicable.
	QuerySeconds  float64 `json:"query_seconds"`
	XactSeconds   float64 `json:"xact_seconds"`
	StateSeconds  float64 `json:"state_seconds"`
	WaitEventType string  `json:"wait_event_type,omitempty"`
	WaitEvent     string  `json:"wait_event,omitempty"`
	// BlockedBy are the PIDs holding locks this session waits for.
	BlockedBy []int `json:"blocked_by,omitempty"`
	// Query is the start of the statement (at most 300 characters), redacted.
	Query string `json:"query,omitempty"`
}

// PostgresReplication is the replication state seen from one server.
type PostgresReplication struct {
	// Replicas are standbys streaming from this server (primary side).
	Replicas []PostgresReplica `json:"replicas,omitempty"`
	// Receiver is the WAL receiver of a standby; nil on a primary.
	Receiver *PostgresReceiver `json:"receiver,omitempty"`
}

// PostgresReplica is one row of pg_stat_replication.
type PostgresReplica struct {
	// Name is the standby's application_name.
	Name      string `json:"name,omitempty"`
	Client    string `json:"client,omitempty"`
	State     string `json:"state"`
	SyncState string `json:"sync_state,omitempty"`
	// ReplayLagSeconds is null when the standby is idle and caught up.
	ReplayLagSeconds *float64 `json:"replay_lag_seconds"`
	// ReplayLagBytes is WAL written on the primary but not yet replayed.
	ReplayLagBytes int64 `json:"replay_lag_bytes"`
}

// PostgresReceiver is the WAL receiver of a standby.
type PostgresReceiver struct {
	// Status is pg_stat_wal_receiver.status (streaming, …); empty when no
	// receiver is running.
	Status string `json:"status"`
	// ReplayDelaySeconds is now() minus the commit time of the last replayed
	// transaction; null before anything was replayed.
	ReplayDelaySeconds *float64 `json:"replay_delay_seconds"`
	// PendingBytes is WAL received but not yet replayed. When it is 0 the
	// standby is caught up, however old the last transaction is.
	PendingBytes int64 `json:"pending_bytes"`
}
