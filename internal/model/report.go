package model

import "time"

// SchemaVersion is the version of the public JSON output schema. Bump it on any
// breaking change to a JSON field name, type or meaning, and note it in the changelog.
const SchemaVersion = 1

// CapabilityGap records something Causewalk could not check, and why.
// It is not an error: partial visibility is normal.
type CapabilityGap struct {
	Target   string `json:"target"`
	Provider string `json:"provider"`
	Check    string `json:"check"`
	// Service is set when the gap concerns one service only, e.g. its logs
	// could not be read.
	Service ServiceID `json:"service,omitempty"`
	// Reason is actionable, e.g. "user deploy is not in the docker group".
	Reason string `json:"reason"`
}

// TargetError records a failure that prevented a stage on a target from running.
type TargetError struct {
	Target string `json:"target"`
	// Stage is "connect", "discover", "collect" or "diagnose".
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// Report is the envelope of every machine-readable Causewalk output
// (scan, diagnose, snapshot). Sections that a command does not produce are empty.
type Report struct {
	SchemaVersion    int       `json:"schema_version"`
	CausewalkVersion string    `json:"causewalk_version"`
	GeneratedAt      time.Time `json:"generated_at"`
	Workspace        string    `json:"workspace,omitempty"`
	// Environment is the workspace environment scanned (--env), if any.
	Environment string   `json:"environment,omitempty"`
	Targets     []string `json:"targets"`

	Services     []Service       `json:"services"`
	Edges        []Edge          `json:"edges,omitempty"`
	Observations []Observation   `json:"observations,omitempty"`
	Findings     []Finding       `json:"findings,omitempty"`
	Gaps         []CapabilityGap `json:"gaps,omitempty"`
	Errors       []TargetError   `json:"errors,omitempty"`
}

// NewReport returns an empty report stamped with the current schema version.
func NewReport(causewalkVersion string, at time.Time) Report {
	return Report{
		SchemaVersion:    SchemaVersion,
		CausewalkVersion: causewalkVersion,
		GeneratedAt:      at.UTC(),
		Targets:          []string{},
		Services:         []Service{},
	}
}
