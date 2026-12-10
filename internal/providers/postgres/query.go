package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/model"
)

// minVersion is the oldest server the queries support (backend_type,
// pg_stat_replication lag columns and the *_wal_* function names are 10+).
const minVersion = 100000

// runtimeParams make the session read-only and short-lived whatever the
// server defaults are; application_name makes it easy to spot in
// pg_stat_activity.
var runtimeParams = map[string]string{
	"application_name":                    "causewalk",
	"client_encoding":                     "UTF8", // pgx's simple protocol needs it; servers may default to another
	"default_transaction_read_only":       "on",
	"statement_timeout":                   "5000",
	"lock_timeout":                        "1000",
	"idle_in_transaction_session_timeout": "10000",
}

// The fixed, read-only queries. Nothing else is ever sent to the server.
const (
	qSettings = `SELECT current_setting('server_version'),
       current_setting('server_version_num')::int,
       pg_is_in_recovery(),
       current_setting('max_connections')::int,
       current_setting('superuser_reserved_connections')::int
         + coalesce(nullif(current_setting('reserved_connections', true), ''), '0')::int,
       current_user::text,
       (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
         OR pg_has_role(current_user, 'pg_read_all_stats', 'USAGE')`

	qConnections = `SELECT coalesce(state, 'unknown'), count(*)::int
FROM pg_stat_activity
WHERE backend_type = 'client backend'
GROUP BY 1`

	qTopClients = `SELECT coalesce(usename::text, ''), coalesce(application_name, ''), coalesce(host(client_addr), ''), count(*)::int
FROM pg_stat_activity
WHERE backend_type = 'client backend'
GROUP BY 1, 2, 3
ORDER BY 4 DESC, 1, 2, 3
LIMIT 5`

	qSessions = `WITH a AS (
  SELECT *, pg_blocking_pids(pid) AS blockers
  FROM pg_stat_activity
  WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()
)
SELECT pid, coalesce(usename::text, ''), coalesce(application_name, ''), coalesce(host(client_addr), ''),
       coalesce(state, ''),
       coalesce(extract(epoch FROM now() - query_start), 0)::float8,
       coalesce(extract(epoch FROM now() - xact_start), 0)::float8,
       coalesce(extract(epoch FROM now() - state_change), 0)::float8,
       coalesce(wait_event_type, ''), coalesce(wait_event, ''),
       blockers,
       left(coalesce(query, ''), 300)
FROM a
WHERE cardinality(blockers) > 0
   OR pid IN (SELECT unnest(blockers) FROM a)
   OR (state <> 'idle' AND now() - coalesce(xact_start, query_start) > interval '30 seconds')
ORDER BY coalesce(xact_start, query_start) NULLS LAST, pid
LIMIT 25`

	qReplicas = `SELECT coalesce(application_name, ''), coalesce(host(client_addr), ''), coalesce(state, ''), coalesce(sync_state, ''),
       extract(epoch FROM replay_lag)::float8,
       coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::int8
FROM pg_stat_replication
ORDER BY 1, 2`

	qReceiver = `SELECT coalesce((SELECT status FROM pg_stat_wal_receiver LIMIT 1), ''),
       extract(epoch FROM now() - pg_last_xact_replay_timestamp())::float8,
       coalesce(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), 0)::int8`
)

// collect logs in through d and reads the statistics views.
func collect(ctx context.Context, d *dialer, a model.PostgresAccess, password string) (model.PostgresStatus, error) {
	cfg, err := connConfig(d, a, password)
	if err != nil {
		return model.PostgresStatus{}, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return model.PostgresStatus{}, err
	}
	defer conn.Close(context.WithoutCancel(ctx))

	st := model.PostgresStatus{Address: d.used, Connections: map[string]int{}, Sessions: []model.PostgresSession{}}
	s := &st
	if err := conn.QueryRow(ctx, qSettings).Scan(&s.Version, &s.VersionNum, &s.InRecovery, &s.MaxConnections,
		&s.ReservedConnections, &s.User, &s.AllStatsVisible); err != nil {
		return model.PostgresStatus{}, fmt.Errorf("read settings: %w", err)
	}
	if s.VersionNum < minVersion {
		return model.PostgresStatus{}, fmt.Errorf("PostgreSQL %s is not supported (10 or newer needed)", s.Version)
	}
	if err := each(ctx, conn, qConnections, func(r pgx.Rows) error {
		var state string
		var n int
		if err := r.Scan(&state, &n); err != nil {
			return err
		}
		s.Connections[state] = n
		return nil
	}); err != nil {
		return model.PostgresStatus{}, fmt.Errorf("count connections: %w", err)
	}

	if err := each(ctx, conn, qTopClients, func(r pgx.Rows) error {
		var c model.PostgresClientCount
		if err := r.Scan(&c.User, &c.Application, &c.Client, &c.Count); err != nil {
			return err
		}
		s.TopClients = append(s.TopClients, c)
		return nil
	}); err != nil {
		return model.PostgresStatus{}, fmt.Errorf("list clients: %w", err)
	}

	if err := each(ctx, conn, qSessions, func(r pgx.Rows) error {
		var ss model.PostgresSession
		var blockers []int32
		if err := r.Scan(&ss.PID, &ss.User, &ss.Application, &ss.Client, &ss.State, &ss.QuerySeconds, &ss.XactSeconds,
			&ss.StateSeconds, &ss.WaitEventType, &ss.WaitEvent, &blockers, &ss.Query); err != nil {
			return err
		}
		for _, b := range blockers {
			ss.BlockedBy = append(ss.BlockedBy, int(b))
		}
		s.Sessions = append(s.Sessions, ss)
		return nil
	}); err != nil {
		return model.PostgresStatus{}, fmt.Errorf("list sessions: %w", err)
	}

	if s.InRecovery {
		var rc model.PostgresReceiver
		if err := conn.QueryRow(ctx, qReceiver).Scan(&rc.Status, &rc.ReplayDelaySeconds, &rc.PendingBytes); err != nil {
			return model.PostgresStatus{}, fmt.Errorf("read standby state: %w", err)
		}
		s.Replication = &model.PostgresReplication{Receiver: &rc}
	} else {
		var reps []model.PostgresReplica
		if err := each(ctx, conn, qReplicas, func(r pgx.Rows) error {
			var rp model.PostgresReplica
			if err := r.Scan(&rp.Name, &rp.Client, &rp.State, &rp.SyncState, &rp.ReplayLagSeconds, &rp.ReplayLagBytes); err != nil {
				return err
			}
			reps = append(reps, rp)
			return nil
		}); err != nil {
			return model.PostgresStatus{}, fmt.Errorf("list replicas: %w", err)
		}
		if len(reps) > 0 {
			s.Replication = &model.PostgresReplication{Replicas: reps}
		}
	}
	return st, nil
}

func each(ctx context.Context, conn *pgx.Conn, sql string, fn func(pgx.Rows) error) error {
	rows, err := conn.Query(ctx, sql)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// connConfig builds a pgx config that only uses what Causewalk was given:
// no ~/.pgpass, no service file, no PG* host or password from the
// environment, and every connection made through the target's dialer.
func connConfig(d *dialer, a model.PostgresAccess, password string) (*pgx.ConnConfig, error) {
	host, port, err := splitFirst(d.addrs)
	if err != nil {
		return nil, err
	}
	db := a.Database
	if db == "" {
		db = "postgres"
	}
	sslmode := a.SSLMode
	if sslmode == "" {
		sslmode = "prefer"
	}
	// User and database match a plain identifier pattern (model.PostgresAccess.Validate),
	// so they need no quoting. password='' stops pgx from reading ~/.pgpass.
	dsn := fmt.Sprintf("host=%s port=%s user=%s dbname=%s sslmode=%s password='' connect_timeout=10",
		host, port, a.User, db, sslmode)
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres connection settings: %w", err)
	}
	cfg.Password = password
	cfg.DialFunc = d.DialContext
	cfg.LookupFunc = func(_ context.Context, h string) ([]string, error) { return []string{h}, nil }
	cfg.RuntimeParams = map[string]string{}
	for k, v := range runtimeParams {
		cfg.RuntimeParams[k] = v
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.ValidateConnect = nil
	cfg.AfterConnect = nil
	cfg.OnNotice = nil
	cfg.OnNotification = nil
	return cfg, nil
}

func splitFirst(addrs []string) (string, string, error) {
	if len(addrs) == 0 {
		return "", "", errors.New("no address")
	}
	a := addrs[0]
	i := strings.LastIndex(a, ":")
	if i < 0 {
		return "", "", fmt.Errorf("bad address %q", a)
	}
	return strings.Trim(a[:i], "[]"), a[i+1:], nil
}

// explain turns a connection or query error into an actionable gap reason.
func explain(err error, a model.PostgresAccess) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "28P01", "28000":
			if pg.Code == "28000" && strings.Contains(pg.Message, "pg_hba.conf") {
				return fmt.Sprintf("login refused by pg_hba.conf for user %s; allow it from the address Causewalk connects from (%s)", a.User, Docs)
			}
			return fmt.Sprintf("password authentication failed for user %s; check the role and the keyring entry (%s)", a.User, Docs)
		case "3D000":
			return fmt.Sprintf("database %q does not exist; set database: in the postgres entry", a.Database)
		case "53300":
			return "the server refused the login: too many clients already (it is out of connection slots)"
		case "57P03":
			return "the server is starting up, shutting down or in crash recovery"
		case "42501":
			return fmt.Sprintf("role %s lacks a privilege the checks need; grant pg_monitor (%s): %s", a.User, Docs, pg.Message)
		}
		return fmt.Sprintf("%s (SQLSTATE %s)", pg.Message, pg.Code)
	}
	var un *discovery.UnreachableError
	if errors.As(err, &un) {
		return un.Error()
	}
	if strings.Contains(err.Error(), "SASL") || strings.Contains(err.Error(), "password") {
		return fmt.Sprintf("login failed for user %s: %v", a.User, err)
	}
	return err.Error()
}
