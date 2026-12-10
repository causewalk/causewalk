package redis

import (
	"fmt"
	"slices"
	"strings"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Detectors returns the redis provider's detectors. They read the
// redis.status observation; thresholds on numbers do not fit the YAML DSL.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{MaxMemory{}, PersistenceFailing{}, AuthFailures{}}
}

const source = "builtin:go/internal/providers/redis/detectors.go"

func finding(info diagnostics.DetectorInfo, sev model.Severity, svc model.ServiceID, title string, ev []model.Evidence, rec, verify []model.Step) model.Finding {
	return model.Finding{
		ID: model.FindingID(info.ID, []model.ServiceID{svc}), RuleID: info.ID, Title: title,
		Severity: sev, Confidence: info.Confidence, Role: info.Role, Services: []model.ServiceID{svc},
		Evidence: ev, Recommendation: rec, Verification: verify,
	}
}

func servers(s *diagnostics.Snapshot) []model.ServiceID {
	ids := make([]model.ServiceID, 0, len(s.Redis))
	for id := range s.Redis {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func size(n int64) string {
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

func age(sec int64) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm", sec/60)
	case sec < 48*3600:
		return fmt.Sprintf("%dh%02dm", sec/3600, sec%3600/60)
	default:
		return fmt.Sprintf("%dd", sec/86400)
	}
}

// ---------------------------------------------------------------------------

// MaxMemory reports a Redis server at its maxmemory limit.
type MaxMemory struct{}

// Info implements diagnostics.Detector.
func (MaxMemory) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "redis.maxmemory-reached", Name: "Redis at its memory limit",
		Description: "Used memory is at least 90% of maxmemory (error from 98%). With maxmemory-policy noeviction " +
			"Redis then rejects writes with \"OOM command not allowed\" (critical); with an eviction policy it " +
			"deletes keys, which shows as cache misses or lost data if Redis is used as a store.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		ServiceType: serviceTypes, Tags: []string{"redis", "memory", "resources"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d MaxMemory) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Redis[id]
		st := o.Data
		if st.MaxMemory <= 0 {
			continue
		}
		pct := float64(st.UsedMemory) * 100 / float64(st.MaxMemory)
		policy := st.MaxMemoryPolicy
		if policy == "" {
			policy = "unknown"
		}
		var sev model.Severity
		switch {
		case pct >= 98 && policy == "noeviction":
			sev = model.SeverityCritical
		case pct >= 98:
			sev = model.SeverityError
		case pct >= 90:
			sev = model.SeverityWarning
		default:
			continue
		}
		ev := []model.Evidence{{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
			"used_memory %s of maxmemory %s (%.0f%%), maxmemory-policy %s", size(st.UsedMemory), size(st.MaxMemory), pct, policy)}}
		switch {
		case policy == "noeviction":
			ev = append(ev, model.Evidence{Service: id, Source: "config", At: o.At, Text: "maxmemory-policy noeviction: at the limit, writes fail with \"OOM command not allowed when used memory > 'maxmemory'\""})
		case st.EvictedKeys > 0:
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
				"%d keys evicted since the server started %s ago", st.EvictedKeys, age(st.UptimeSeconds))})
		}
		out = append(out, finding(info, sev, id, fmt.Sprintf("Redis memory at %.0f%% of maxmemory", pct), ev,
			[]model.Step{
				{Text: "See what uses the memory (read-only, run manually; --bigkeys scans the keyspace, prefer a replica or a quiet time).", Command: "redis-cli INFO memory && redis-cli --bigkeys"},
				{Text: "Check for keys without expiry that should have one, and for unexpected key growth; fix it in the application."},
				{Text: "If the data set legitimately grew, raise maxmemory (and the container memory limit above it) after checking the host has the memory. A cache can use an eviction policy such as allkeys-lru; a store should keep noeviction and get more memory."},
			},
			[]model.Step{{Text: "used_memory stays below 90% of maxmemory and no OOM errors appear in clients.", Command: "redis-cli INFO memory"}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// PersistenceFailing reports failing RDB snapshots or AOF writes.
type PersistenceFailing struct{}

// Info implements diagnostics.Detector.
func (PersistenceFailing) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "redis.persistence-failing", Name: "Redis cannot persist data",
		Description: "The last RDB background save, AOF write or AOF rewrite failed (INFO persistence status err). " +
			"With stop-writes-on-bgsave-error yes (the default) Redis refuses writes after a failed save; data since " +
			"the last good save is lost if Redis stops. Usually a full or read-only disk, permissions, or fork failing for lack of memory.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		ServiceType: serviceTypes, Tags: []string{"redis", "persistence", "disk"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d PersistenceFailing) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Redis[id]
		st := o.Data
		var ev []model.Evidence
		var what []string
		if st.RDBLastBgsaveStatus == "err" {
			what = append(what, "RDB save")
			text := fmt.Sprintf("rdb_last_bgsave_status:err; %d changes not saved", st.RDBChangesSinceLastSave)
			if st.RDBLastSaveAgeSeconds != nil {
				text += fmt.Sprintf(", last successful save %s ago", age(*st.RDBLastSaveAgeSeconds))
			}
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: text})
		}
		if st.AOFEnabled && st.AOFLastWriteStatus == "err" {
			what = append(what, "AOF write")
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: "aof_last_write_status:err: appending to the AOF file failed"})
		}
		if st.AOFEnabled && st.AOFLastBgrewriteStatus == "err" {
			what = append(what, "AOF rewrite")
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: "aof_last_bgrewrite_status:err: the last AOF rewrite failed"})
		}
		if len(ev) == 0 {
			continue
		}
		out = append(out, finding(info, info.Severity, id, "Redis persistence failing: "+strings.Join(what, ", "), ev,
			[]model.Step{
				{Text: "Read the reason in the Redis log: look for \"Background saving error\", \"Can't save in background\" or \"Error writing to the AOF file\" (read-only, run manually).", Command: "docker logs --since 1h CONTAINER 2>&1 | grep -iE 'save|aof|fork|No space'"},
				{Text: "Check free space and permissions of the data directory, and whether fork fails for lack of memory (vm.overcommit_memory)."},
				{Text: "After fixing the cause, copy the current data files (dump.rdb, appendonlydir) somewhere safe before forcing a new save; never delete them."},
			},
			[]model.Step{{Text: "rdb_last_bgsave_status and aof_last_write_status are ok again.", Command: "redis-cli INFO persistence"}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// AuthFailures reports recent failed logins recorded in ACL LOG.
type AuthFailures struct{}

// recentAuth is how old the latest failed login of an ACL LOG entry may be.
const recentAuth = 30 * 60

// Info implements diagnostics.Detector.
func (AuthFailures) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "redis.auth-failures", Name: "Failed logins to Redis",
		Description: "ACL LOG records failed AUTH attempts in the last 30 minutes. Usually a client with an old or " +
			"missing password after a password change (its requests then fail with WRONGPASS or NOAUTH); an unknown " +
			"client address can also mean someone is guessing passwords.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		ServiceType: serviceTypes, Tags: []string{"redis", "auth", "security"}, Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d AuthFailures) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range servers(s) {
		o := s.Redis[id]
		var ev []model.Evidence
		var total int64
		for _, f := range o.Data.AuthFailures {
			if f.AgeSeconds > recentAuth {
				continue
			}
			total += f.Count
			if len(ev) >= 5 {
				continue
			}
			from := f.Client
			if from == "" {
				from = "an unknown client"
			}
			user := f.Username
			if user == "" {
				user = "default"
			}
			ev = append(ev, model.Evidence{Service: id, Source: "metrics", At: o.At, Text: fmt.Sprintf(
				"%d failed %s as user %s from %s, last %s ago", f.Count, plural(f.Count, "login", "logins"), user, from, age(int64(f.AgeSeconds)))})
		}
		if total == 0 {
			continue
		}
		out = append(out, finding(info, info.Severity, id, fmt.Sprintf("%d failed Redis %s in the last 30 minutes", total, plural(total, "login", "logins")), ev,
			[]model.Step{
				{Text: "Identify the client by its address (container IP or host), then check which password it is configured with (env, secret, config file)."},
				{Text: "Update the client's password and restart it the way you normally deploy it; do not loosen Redis authentication."},
				{Text: "If the address is unknown, treat it as a possible attack: check who can reach the Redis port and restrict it (bind, firewall, Docker network)."},
			},
			[]model.Step{{Text: "No new auth entries appear in ACL LOG (read-only, run manually).", Command: "redis-cli ACL LOG 10"}},
		))
	}
	return out
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
