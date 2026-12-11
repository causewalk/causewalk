package sdk

import "time"

// KindFinding is the observation kind of a plugin's diagnosis. Causewalk's
// plugin.findings detector turns valid ones into findings; invalid ones are
// dropped.
const KindFinding = "plugin.finding"

// Severities, confidences and roles a finding may have.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityError    = "error"
	SeverityCritical = "critical"

	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"

	// RoleCause: the problem is a root cause candidate (corrupt data,
	// exhausted limit). RoleSymptom: it is caused by something else
	// (connection refused). RoleEither: it can be both.
	RoleCause   = "cause"
	RoleSymptom = "symptom"
	RoleEither  = "either"
)

// Finding is a plugin's diagnosis of one service: a candidate with evidence,
// never a certainty.
type Finding struct {
	// RuleID is "<plugin>.<kebab-name>", e.g. "memcached.connection-limit".
	RuleID     string `json:"rule_id"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Role       string `json:"role"`
	// Evidence: at most 5 items are kept.
	Evidence []Evidence `json:"evidence"`
	// Recommendation is ordered and run manually by the user: put a
	// backup or verification step before anything that changes data.
	Recommendation []Step `json:"recommendation,omitempty"`
	Verification   []Step `json:"verification,omitempty"`
}

// Evidence is one fact behind a finding. Source is e.g. "metrics", "logs" or
// "state"; At is when it was seen (zero for current state).
type Evidence struct {
	Source string    `json:"source"`
	Text   string    `json:"text"`
	At     time.Time `json:"at,omitzero"`
}

// Step is a manual step; Command, if set, is shown for the user to run.
type Step struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

// FindingObservation wraps a finding about service as an observation.
func FindingObservation(service string, at time.Time, f Finding) (Observation, error) {
	return NewObservation(service, KindFinding, at, f)
}
