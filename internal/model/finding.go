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

	// RootCause is set by correlation: nothing explains this finding and its role
	// is not "symptom". Still a candidate, not a certainty.
	RootCause bool `json:"root_cause"`
	// CausedBy lists IDs of findings that likely explain this one.
	CausedBy []string `json:"caused_by,omitempty"`
	// Impacts lists IDs of findings this one likely explains.
	Impacts []string `json:"impacts,omitempty"`
	// LinkReasons explains each correlation link in plain language.
	LinkReasons []string `json:"link_reasons,omitempty"`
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

// Step is a recommended or verification step. StackDoctor never executes steps.
type Step struct {
	Text string `json:"text"`
	// Command is an optional command the user may run manually.
	Command string `json:"command,omitempty"`
}
