package model

import "time"

// DiffSchemaVersion is the version of the Diff JSON (stackdoctor diff -o json).
const DiffSchemaVersion = 1

// Diff is the semantic difference between two reports, usually two
// snapshots: what was added, removed or changed per service and host, which
// findings are new or resolved and which dependencies appeared or vanished.
type Diff struct {
	SchemaVersion int      `json:"schema_version"`
	From          DiffSide `json:"from"`
	To            DiffSide `json:"to"`
	// TargetsAdded and TargetsRemoved are targets present on only one side.
	TargetsAdded   []string `json:"targets_added,omitempty"`
	TargetsRemoved []string `json:"targets_removed,omitempty"`
	// Unscanned are targets that could not be scanned on one side; they are
	// not compared (their services are not reported as removed).
	Unscanned []UnscannedTarget `json:"unscanned,omitempty"`
	Services  []ServiceDiff     `json:"services"`
	Hosts     []HostDiff        `json:"hosts,omitempty"`
	// FindingsNew are findings in To that From did not have; FindingsResolved
	// the reverse. Matched by rule and services.
	FindingsNew      []FindingRef `json:"findings_new,omitempty"`
	FindingsResolved []FindingRef `json:"findings_resolved,omitempty"`
	EdgesAdded       []EdgeRef    `json:"edges_added,omitempty"`
	EdgesRemoved     []EdgeRef    `json:"edges_removed,omitempty"`
	// Notes say what could not be compared, e.g. a side without configuration data.
	Notes []string `json:"notes,omitempty"`
}

// UnscannedTarget is a target left out of a diff.
type UnscannedTarget struct {
	Target string `json:"target"`
	// Side is the name of the side it could not be scanned on.
	Side   string `json:"side"`
	Reason string `json:"reason,omitempty"`
}

// DiffSide identifies one side of a diff.
type DiffSide struct {
	// Name is the snapshot name, or "live" for a scan made by the diff command.
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Workspace string    `json:"workspace,omitempty"`
	Targets   []string  `json:"targets"`
}

// Diff statuses of a service.
const (
	DiffAdded   = "added"
	DiffRemoved = "removed"
	DiffChanged = "changed"
)

// ServiceDiff lists the changes of one service.
type ServiceDiff struct {
	Service ServiceID `json:"service"`
	Target  string    `json:"target"`
	Name    string    `json:"name"`
	// Status is added, removed or changed.
	Status  string   `json:"status"`
	Changes []Change `json:"changes,omitempty"`
}

// HostDiff lists the changes of one target's host facts.
type HostDiff struct {
	Target  string   `json:"target"`
	Changes []Change `json:"changes"`
}

// Change is one changed property. From and To are display values ("1 GiB",
// "redis:7.2"); empty means absent on that side.
type Change struct {
	// Field names the property: image, image_id, env.NAME, memory_limit,
	// cpu_limit, jvm.max_heap, port, mount, network, health, restart_count, …
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	// Note explains the change, e.g. "halved" or "secret value: not compared".
	Note string `json:"note,omitempty"`
}

// FindingRef names a finding in a diff.
type FindingRef struct {
	RuleID   string      `json:"rule_id"`
	Title    string      `json:"title"`
	Severity Severity    `json:"severity"`
	Services []ServiceID `json:"services"`
}

// EdgeRef names a dependency in a diff.
type EdgeRef struct {
	From       ServiceID  `json:"from"`
	To         ServiceID  `json:"to"`
	Source     EdgeSource `json:"source"`
	Confidence Confidence `json:"confidence"`
}
