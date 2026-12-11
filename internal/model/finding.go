package model

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// Edge is a directed dependency: From depends on To.
type Edge struct {
	From       ServiceID  `json:"from"`
	To         ServiceID  `json:"to"`
	Source     EdgeSource `json:"source"`
	Confidence Confidence `json:"confidence"`
	// Evidence explains the edge, e.g. "REDIS_HOST=redis in backend env".
	Evidence string `json:"evidence,omitempty"`
}

// Finding is a detected problem. It is a candidate, never a certainty.
type Finding struct {
	ID             string      `json:"id"`
	RuleID         string      `json:"rule_id"`
	Title          string      `json:"title"`
	Severity       Severity    `json:"severity"`
	Confidence     Confidence  `json:"confidence"`
	Role           Role        `json:"role"`
	Services       []ServiceID `json:"services"`
	Evidence       []Evidence  `json:"evidence"`
	Recommendation []Step      `json:"recommendation,omitempty"`
	Verification   []Step      `json:"verification,omitempty"`
	// Origin says where a finding's rule comes from when it is not built in:
	// "community:NAME" (a trusted rule repository) or "plugin:NAME".
	Origin string `json:"origin,omitempty"`

	// RootCause is set by correlation: nothing explains this finding and its role
	// is not "symptom". Still a candidate, not a certainty.
	RootCause bool `json:"root_cause"`
	// CausedBy lists IDs of findings that likely explain this one.
	CausedBy []string `json:"caused_by,omitempty"`
	// Impacts lists IDs of findings this one likely explains.
	Impacts []string `json:"impacts,omitempty"`
	// LinkReasons explains each correlation link in plain language, in the order
	// of Links (the same text as links[].reason).
	LinkReasons []string `json:"link_reasons,omitempty"`
	// Links are the correlation links to the findings in CausedBy, strongest first.
	Links []Link `json:"links,omitempty"`
}

// Link is one correlation link from a finding to a finding that likely explains
// it. Like findings, links are candidates: Confidence says how strong the
// evidence for the link is, Reason explains it.
type Link struct {
	// Cause is the ID of the finding that likely explains this one.
	Cause string   `json:"cause"`
	Kind  LinkKind `json:"kind"`
	// Confidence is the weakest of the cause finding's confidence, the edge's
	// confidence (dependency links) and what the timing supports.
	Confidence Confidence `json:"confidence"`
	// Edge is the dependency edge the link follows (dependency links only).
	Edge *Edge `json:"edge,omitempty"`
	// LagSeconds is how long after the cause's first timestamped evidence this
	// finding's began; negative within the clock-skew tolerance. Omitted when
	// either side has no timestamped (log, event) evidence.
	LagSeconds *int   `json:"lag_seconds,omitempty"`
	Reason     string `json:"reason"`
}

// FindingID returns a deterministic ID for a rule firing on a set of services.
// The same problem on the same services gets the same ID across runs, which lets
// snapshots and agents track a finding over time.
func FindingID(ruleID string, services []ServiceID) string {
	ids := make([]string, len(services))
	for i, s := range services {
		ids[i] = string(s)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	sum := sha256.Sum256([]byte(ruleID + "\x00" + strings.Join(ids, "\x00")))
	return "f_" + hex.EncodeToString(sum[:6])
}

// Evidence is one piece of data supporting a finding. Text is always redacted.
type Evidence struct {
	Service ServiceID `json:"service,omitempty"`
	// Source is where the evidence came from: "logs", "state", "events", "config", "metrics".
	Source string    `json:"source"`
	At     time.Time `json:"at"`
	Text   string    `json:"text"`
}

// Step is a recommended or verification step. Causewalk never executes steps.
type Step struct {
	Text string `json:"text"`
	// Command is an optional command the user may run manually.
	Command string `json:"command,omitempty"`
}
