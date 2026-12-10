package postgres

import (
	"fmt"
	"slices"
	"strings"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Detectors returns the postgres provider's detectors. They read the
// postgres.status observation; thresholds on numbers do not fit the YAML DSL.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{
		ConnectionsNearLimit{}, LongRunningQuery{}, IdleInTransaction{}, LockWait{}, ReplicationLag{},
	}
}

const source = "builtin:go/internal/providers/postgres/detectors.go"

// maxEvidence caps the sessions quoted per finding.
const maxEvidence = 5

func finding(info diagnostics.DetectorInfo, sev model.Severity, svc model.ServiceID, title string, ev []model.Evidence, rec, verify []model.Step) model.Finding {
	return model.Finding{
		ID: model.FindingID(info.ID, []model.ServiceID{svc}), RuleID: info.ID, Title: title,
		Severity: sev, Confidence: info.Confidence, Role: info.Role, Services: []model.ServiceID{svc},
		Evidence: ev, Recommendation: rec, Verification: verify,
	}
}

func servers(s *diagnostics.Snapshot) []model.ServiceID {
	ids := make([]model.ServiceID, 0, len(s.Postgres))
	for id := range s.Postgres {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func worse(a, b model.Severity) model.Severity {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// age formats seconds like "45s", "12m" or "3h05m".
func age(sec float64) string {
	s := int(sec)
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm", s/60)
	default:
		return fmt.Sprintf("%dh%02dm", s/3600, s%3600/60)
	}
}

// who describes a session: "pid 4321 (billing, app@10.0.0.7)".
func who(ss model.PostgresSession) string {
	var parts []string
	if ss.Application != "" {
		parts = append(parts, ss.Application)
	}
	switch {
	case ss.User != "" && ss.Client != "":
		parts = append(parts, ss.User+"@"+ss.Client)
	case ss.User != "":
		parts = append(parts, ss.User)
	}
	if len(parts) == 0 {
		return fmt.Sprintf("pid %d", ss.PID)
	}
	return fmt.Sprintf("pid %d (%s)", ss.PID, strings.Join(parts, ", "))
}

func quoted(q string) string {
	q = strings.Join(strings.Fields(q), " ")
	if q == "" || strings.HasPrefix(q, "<insufficient privilege>") {
		return ""
	}
	return ": " + q
}

func isIdleInTx(state string) bool { return strings.HasPrefix(state, "idle in transaction") }

// blocking returns the sessions each PID blocks.
func blocking(sessions []model.PostgresSession) map[int][]int {
	out := map[int][]int{}
	for _, ss := range sessions {
		for _, b := range ss.BlockedBy {
			out[b] = append(out[b], ss.PID)
		}
	}
	return out
}

const activityQuery = `psql -c "SELECT pid, usename, application_name, client_addr, state, now() - xact_start AS xact_age, now() - query_start AS query_age, wait_event_type, wait_event, pg_blocking_pids(pid) AS blocked_by, left(query, 120) FROM pg_stat_activity WHERE backend_type = 'client backend' AND state <> 'idle' ORDER BY xact_start"`

// ---------------------------------------------------------------------------

// ConnectionsNearLimit reports a server that is close to max_connections.
type ConnectionsNearLimit struct{}

// Info implements diagnostics.Detector.
func (ConnectionsNearLimit) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "postgres.connections-near-limit", Name: "PostgreSQL close to its connection limit",
		Description: "Client sessions use most of the connection slots ordinary roles may use (max_connections minus " +
			"reserved slots). When they are gone, new logins fail with \"too many clients already\". " +
			"≥ 85% warning, ≥ 95% error, all slots taken critical.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		ServiceType: []string{ServiceType}, Tags: []string{"postgres", "connections", "resources"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d ConnectionsNearLimit) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Postgres[id]
		st := o.Data
		usable := st.MaxConnections - st.ReservedConnections
		if usable <= 0 {
			continue
		}
		total := 0
		states := make([]string, 0, len(st.Connections))
		for state, n := range st.Connections {
			total += n
			states = append(states, state)
		}
		pct := float64(total) * 100 / float64(usable)
		var sev model.Severity
		switch {
		case total >= usable:
			sev = model.SeverityCritical
		case pct >= 95:
			sev = model.SeverityError
		case pct >= 85:
			sev = model.SeverityWarning
		default:
			continue
		}
		slices.Sort(states)
		var byState []string
		for _, state := range states {
			byState = append(byState, fmt.Sprintf("%s %d", state, st.Connections[state]))
		}
		ev := []model.Evidence{{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
			"%d of %d usable connections in use (%.0f%%; max_connections %d, %d reserved): %s",
			total, usable, pct, st.MaxConnections, st.ReservedConnections, strings.Join(byState, ", "))}}
		if len(st.TopClients) > 0 {
			var top []string
			for _, c := range st.TopClients {
				name := c.Application
				if name == "" {
					name = "(no application_name)"
				}
				from := c.User
				if c.Client != "" {
					from += "@" + c.Client
				}
				top = append(top, fmt.Sprintf("%s %s: %d", name, from, c.Count))
			}
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: "most sessions: " + strings.Join(top, "; ")})
		}
		out = append(out, finding(info, sev, id, fmt.Sprintf("PostgreSQL connections at %.0f%% of the limit", pct), ev,
			[]model.Step{
				{Text: "See which applications hold the connections (read-only, run manually).", Command: `psql -c "SELECT usename, application_name, client_addr, state, count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' GROUP BY 1,2,3,4 ORDER BY 5 DESC"`},
				{Text: "Many \"idle\" sessions mean pools larger than needed; many \"idle in transaction\" mean an application does not commit. Size pools so their sum stays below the limit, or put PgBouncer in front."},
				{Text: "Raising max_connections needs a restart and more memory; do it only after the pools are sized."},
			},
			[]model.Step{{Text: "Connections stay below 85% of the usable slots under normal load.", Command: `psql -c "SELECT count(*), current_setting('max_connections') FROM pg_stat_activity WHERE backend_type = 'client backend'"`}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// LongRunningQuery reports statements that have been running for a long time.
type LongRunningQuery struct{}

// Thresholds for LongRunningQuery, in seconds.
const (
	longQueryWarn  = 5 * 60
	longQueryError = 60 * 60
)

// Info implements diagnostics.Detector.
func (LongRunningQuery) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "postgres.long-running-query", Name: "Long-running PostgreSQL query",
		Description: "A statement has been running for at least 5 minutes (error from 1 hour), not counting " +
			"sessions that only wait for a lock (postgres.lock-wait). Long statements hold locks and old " +
			"snapshots, which blocks other writers and keeps VACUUM from cleaning up.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		ServiceType: []string{ServiceType}, Tags: []string{"postgres", "queries", "performance"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d LongRunningQuery) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Postgres[id]
		var sev model.Severity
		var ev []model.Evidence
		n := 0
		for _, ss := range o.Data.Sessions {
			if ss.State != "active" || len(ss.BlockedBy) > 0 || ss.WaitEventType == "Lock" || ss.QuerySeconds < longQueryWarn {
				continue
			}
			n++
			if ss.QuerySeconds >= longQueryError {
				sev = worse(sev, model.SeverityError)
			} else {
				sev = worse(sev, model.SeverityWarning)
			}
			if len(ev) < maxEvidence {
				ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
					"%s has been running one statement for %s%s", who(ss), age(ss.QuerySeconds), quoted(ss.Query))})
			}
		}
		if n == 0 {
			continue
		}
		out = append(out, finding(info, sev, id, fmt.Sprintf("%d long-running PostgreSQL %s", n, plural(n, "query", "queries")), ev,
			[]model.Step{
				{Text: "Look at the running statements (read-only, run manually).", Command: activityQuery},
				{Text: "Check the plan of the statement in a test copy with EXPLAIN (not EXPLAIN ANALYZE, which runs it) and add the missing index or limit it."},
				{Text: "If it must stop, ask its owner first, then cancel it; cancelling only rolls back that statement (run manually).", Command: `psql -c "SELECT pg_cancel_backend(PID)"`},
			},
			[]model.Step{{Text: "No statement runs longer than 5 minutes.", Command: activityQuery}},
		))
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---------------------------------------------------------------------------

// IdleInTransaction reports sessions that opened a transaction and stopped.
type IdleInTransaction struct{}

// Thresholds for IdleInTransaction, in seconds.
const (
	idleTxWarn  = 5 * 60
	idleTxError = 60 * 60
)

// Info implements diagnostics.Detector.
func (IdleInTransaction) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "postgres.idle-in-transaction", Name: "PostgreSQL session idle in transaction",
		Description: "A session opened a transaction and has done nothing for at least 5 minutes (error from 1 hour " +
			"or when it blocks other sessions). It keeps its locks and an old snapshot: other writers wait, and " +
			"VACUUM cannot remove dead rows. Usually an application that forgets to commit or roll back.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		ServiceType: []string{ServiceType}, Tags: []string{"postgres", "transactions", "locks"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d IdleInTransaction) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Postgres[id]
		blocks := blocking(o.Data.Sessions)
		var sev model.Severity
		var ev []model.Evidence
		n := 0
		for _, ss := range o.Data.Sessions {
			if !isIdleInTx(ss.State) || ss.StateSeconds < idleTxWarn {
				continue
			}
			n++
			victims := blocks[ss.PID]
			if ss.StateSeconds >= idleTxError || len(victims) > 0 {
				sev = worse(sev, model.SeverityError)
			} else {
				sev = worse(sev, model.SeverityWarning)
			}
			if len(ev) < maxEvidence {
				text := fmt.Sprintf("%s has been %s for %s (transaction open %s); last statement%s",
					who(ss), ss.State, age(ss.StateSeconds), age(ss.XactSeconds), orNone(quoted(ss.Query)))
				if len(victims) > 0 {
					text += fmt.Sprintf("; blocks %d %s (pid %s)", len(victims), plural(len(victims), "session", "sessions"), pids(victims))
				}
				ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: text})
			}
		}
		if n == 0 {
			continue
		}
		out = append(out, finding(info, sev, id, fmt.Sprintf("%d PostgreSQL %s idle in transaction", n, plural(n, "session", "sessions")), ev,
			[]model.Step{
				{Text: "Find the application and code path that opens the transaction (read-only, run manually).", Command: activityQuery},
				{Text: "Fix the application so every transaction ends with COMMIT or ROLLBACK, including on errors; check connection pool settings such as autocommit."},
				{Text: "As a safety net, set idle_in_transaction_session_timeout for the application's role (e.g. ALTER ROLE app SET idle_in_transaction_session_timeout = '10min'); this is a configuration change, review it first."},
				{Text: "To release the locks now, terminate the session after confirming with its owner; its open transaction is rolled back, so uncommitted work is lost (run manually).", Command: `psql -c "SELECT pg_terminate_backend(PID)"`},
			},
			[]model.Step{{Text: "No session stays idle in transaction for more than a few minutes.", Command: activityQuery}},
		))
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return " not visible"
	}
	return s
}

func pids(list []int) string {
	s := make([]string, len(list))
	for i, p := range list {
		s[i] = fmt.Sprint(p)
	}
	return strings.Join(s, ", ")
}

// ---------------------------------------------------------------------------

// LockWait reports sessions waiting for locks other sessions hold.
type LockWait struct{}

// Thresholds for LockWait, in seconds.
const (
	lockWaitWarn  = 30
	lockWaitError = 5 * 60
)

// Info implements diagnostics.Detector.
func (LockWait) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "postgres.lock-wait", Name: "PostgreSQL sessions blocked by locks",
		Description: "Sessions have been waiting at least 30 seconds (error from 5 minutes) for a lock another " +
			"session holds. Requests that touch the same rows or tables hang until the blocker ends. " +
			"The evidence names the blocking sessions and what they are doing.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		ServiceType: []string{ServiceType}, Tags: []string{"postgres", "locks"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d LockWait) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Postgres[id]
		byPID := map[int]model.PostgresSession{}
		for _, ss := range o.Data.Sessions {
			byPID[ss.PID] = ss
		}
		var sev model.Severity
		var ev []model.Evidence
		n := 0
		for _, ss := range o.Data.Sessions {
			if len(ss.BlockedBy) == 0 || ss.QuerySeconds < lockWaitWarn {
				continue
			}
			n++
			if ss.QuerySeconds >= lockWaitError {
				sev = worse(sev, model.SeverityError)
			} else {
				sev = worse(sev, model.SeverityWarning)
			}
			if len(ev) >= maxEvidence {
				continue
			}
			wait := "a lock"
			if ss.WaitEvent != "" {
				wait = ss.WaitEventType + ":" + ss.WaitEvent
			}
			var blockers []string
			for _, b := range ss.BlockedBy {
				bs, ok := byPID[b]
				if !ok {
					blockers = append(blockers, fmt.Sprintf("pid %d", b))
					continue
				}
				blockers = append(blockers, fmt.Sprintf("%s, %s for %s%s", who(bs), bs.State, age(bs.StateSeconds), quoted(bs.Query)))
			}
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
				"%s has waited %s on %s%s; blocked by %s", who(ss), age(ss.QuerySeconds), wait, quoted(ss.Query), strings.Join(blockers, "; "))})
		}
		if n == 0 {
			continue
		}
		out = append(out, finding(info, sev, id, fmt.Sprintf("%d PostgreSQL %s waiting for locks", n, plural(n, "session", "sessions")), ev,
			[]model.Step{
				{Text: "See who blocks whom (read-only, run manually).", Command: `psql -c "SELECT pid, pg_blocking_pids(pid) AS blocked_by, state, now() - query_start AS waiting, left(query, 120) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0"`},
				{Text: "Deal with the blocker, not the waiters: a session idle in transaction or a long statement (see the related findings). Confirm with its owner before cancelling or terminating it; terminating rolls back its open transaction."},
				{Text: "Long-term: keep transactions short and take locks in a consistent order; run schema changes with lock_timeout set."},
			},
			[]model.Step{{Text: "No session waits more than a few seconds for a lock.", Command: `psql -c "SELECT count(*) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0"`}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// ReplicationLag reports standbys that fall behind or stopped streaming.
type ReplicationLag struct{}

// Thresholds for ReplicationLag, in seconds.
const (
	lagWarn  = 60
	lagError = 10 * 60
)

// Info implements diagnostics.Detector.
func (ReplicationLag) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "postgres.replication-lag", Name: "PostgreSQL replication behind or not streaming",
		Description: "On a primary: a standby replays WAL at least 60 s late (error from 10 minutes) or is not in " +
			"the streaming state. On a standby: it has WAL it has not replayed for at least 60 s, or no WAL receiver " +
			"is streaming. Reads from the standby return old data, and failover would lose or delay transactions.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		ServiceType: []string{ServiceType}, Tags: []string{"postgres", "replication"}, Source: source,
	}
}

func lagSeverity(sec float64) model.Severity {
	switch {
	case sec >= lagError:
		return model.SeverityError
	case sec >= lagWarn:
		return model.SeverityWarning
	}
	return ""
}

// Detect implements diagnostics.Detector.
func (d ReplicationLag) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Postgres[id]
		rep := o.Data.Replication
		if rep == nil {
			continue
		}
		var sev model.Severity
		var ev []model.Evidence
		add := func(sv model.Severity, format string, args ...any) {
			sev = worse(sev, sv)
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(format, args...)})
		}
		for _, r := range rep.Replicas {
			name := r.Name
			if r.Client != "" {
				name += " (" + r.Client + ")"
			}
			if r.State != "streaming" {
				add(model.SeverityWarning, "standby %s is %q, not streaming", name, r.State)
				continue
			}
			if r.ReplayLagSeconds != nil {
				if sv := lagSeverity(*r.ReplayLagSeconds); sv != "" {
					add(sv, "standby %s replays %s behind (%s of WAL not replayed)", name, age(*r.ReplayLagSeconds), walSize(r.ReplayLagBytes))
				}
			}
		}
		if rc := rep.Receiver; rc != nil {
			switch {
			case rc.Status != "streaming":
				status := rc.Status
				if status == "" {
					status = "not running"
				}
				add(model.SeverityWarning, "this standby's WAL receiver is %s: it receives no changes from the primary", status)
			case rc.PendingBytes > 0 && rc.ReplayDelaySeconds != nil:
				if sv := lagSeverity(*rc.ReplayDelaySeconds); sv != "" {
					add(sv, "this standby is %s behind: %s received but not replayed yet", age(*rc.ReplayDelaySeconds), walSize(rc.PendingBytes))
				}
			}
		}
		if sev == "" {
			continue
		}
		out = append(out, finding(info, sev, id, "PostgreSQL replication behind or not streaming", ev,
			[]model.Step{
				{Text: "On the primary, check every standby's state and lag (read-only, run manually).", Command: `psql -c "SELECT application_name, client_addr, state, sync_state, write_lag, flush_lag, replay_lag FROM pg_stat_replication"`},
				{Text: "On the standby, check the WAL receiver and its log for connection or authentication errors.", Command: `psql -c "SELECT status, last_msg_receipt_time, latest_end_time FROM pg_stat_wal_receiver"`},
				{Text: "Replay lag with a healthy receiver usually means long queries on the standby (hot_standby_feedback, max_standby_streaming_delay) or a slow disk; a stopped receiver means network, pg_hba.conf or a missing WAL segment on the primary."},
			},
			[]model.Step{{Text: "Every standby is streaming and replay_lag stays under a minute."}},
		))
	}
	return out
}

// walSize formats a WAL size.
func walSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}
