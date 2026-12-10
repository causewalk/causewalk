package mcp

import (
	"time"

	"github.com/causewalk/causewalk/internal/model"
)

// TargetList is the output of list_targets.
type TargetList struct {
	Targets []TargetInfo `json:"targets"`
	// Workspace is the name of the workspace file in use, if any.
	Workspace     string            `json:"workspace,omitempty"`
	WorkspaceFile string            `json:"workspace_file,omitempty"`
	Environments  []EnvironmentInfo `json:"environments,omitempty"`
}

// TargetInfo is one selectable target.
type TargetInfo struct {
	Name string `json:"name"`
	// Type is local, ssh or docker-context.
	Type string `json:"type"`
	// Destination is where it connects: an SSH destination or a Docker context.
	Destination string `json:"destination,omitempty"`
	// Source is builtin (local), saved (causewalk target add) or workspace.
	Source string `json:"source"`
}

// EnvironmentInfo is one workspace environment.
type EnvironmentInfo struct {
	Name    string   `json:"name"`
	Targets []string `json:"targets"`
}

// SnapshotInfo is one saved snapshot.
type SnapshotInfo struct {
	// Name is what compare_snapshots takes (workspace/name when qualified).
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	Targets   []string  `json:"targets"`
	Services  int       `json:"services"`
	Findings  int       `json:"findings"`
	// Error is set when the snapshot file could not be read.
	Error string `json:"error,omitempty"`
}

// ScopeInput selects targets; shared by every scanning tool.
type ScopeInput struct {
	Targets []string `json:"targets,omitempty" jsonschema:"target names from list_targets, or \"local\" for this machine. Default: this machine (its active Docker context)"`
	Env     string   `json:"env,omitempty" jsonschema:"workspace environment from list_targets: scans all its targets in parallel. Do not combine with targets"`
	Since   string   `json:"since,omitempty" jsonschema:"how far back to read logs and events, as a duration like 30m or 2h. Default 30m, maximum 168h"`
	Refresh bool     `json:"refresh,omitempty" jsonschema:"scan again instead of reusing a result from the last minute"`
}

// Scope says what a result covers.
type Scope struct {
	GeneratedAt time.Time `json:"generated_at"`
	Targets     []string  `json:"targets"`
	Workspace   string    `json:"workspace,omitempty"`
	Environment string    `json:"environment,omitempty"`
	// Gaps are checks that could not run (missing permission, tool absent).
	Gaps []model.CapabilityGap `json:"gaps,omitempty"`
	// Errors are targets or stages that failed, e.g. a host that was unreachable.
	Errors []model.TargetError `json:"errors,omitempty"`
}

// ServiceSummary is one line of a service list.
type ServiceSummary struct {
	ID      model.ServiceID   `json:"id"`
	Name    string            `json:"name"`
	Kind    model.ServiceKind `json:"kind"`
	Type    string            `json:"type"`
	Target  string            `json:"target"`
	Project string            `json:"project,omitempty"`
	Image   string            `json:"image,omitempty"`
	// Status is the container status (running, restarting, exited …) or the
	// systemd state (failed/failed).
	Status   string `json:"status,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Health   string `json:"health,omitempty"`
	Restarts int    `json:"restarts,omitempty"`
	// Findings counts findings on this service; WorstSeverity is the highest.
	Findings      int            `json:"findings,omitempty"`
	WorstSeverity model.Severity `json:"worst_severity,omitempty"`
}

// ScanOutput is the output of scan_target.
type ScanOutput struct {
	Scope
	Docker   []DockerView     `json:"docker,omitempty"`
	Hosts    []HostView       `json:"hosts,omitempty"`
	Services []ServiceSummary `json:"services"`
	Summary  string           `json:"summary"`
}

// DockerView is the Docker engine found on a target.
type DockerView struct {
	Target string             `json:"target"`
	Engine model.DockerEngine `json:"engine"`
}

// HostView is the host facts of a target, without its listening sockets.
type HostView struct {
	Target string          `json:"target"`
	Facts  model.HostFacts `json:"facts"`
}

// ListServicesInput is the input of list_services.
type ListServicesInput struct {
	ScopeInput
	Query        string `json:"query,omitempty" jsonschema:"only services whose name, project, image or type contains this text (case-insensitive)"`
	ProblemsOnly bool   `json:"problems_only,omitempty" jsonschema:"only services that have findings, are not running, are unhealthy or restarted"`
}

// ServiceList is the output of list_services.
type ServiceList struct {
	Scope
	Services []ServiceSummary `json:"services"`
	// Total is the number of services before filtering.
	Total int `json:"total"`
}

// ServiceInput selects one service.
type ServiceInput struct {
	ScopeInput
	Service string `json:"service" jsonschema:"service ID (target/kind/name) or name, as returned by list_services"`
}

// ServiceDetail is the output of inspect_service.
type ServiceDetail struct {
	Scope
	Service model.Service `json:"service"`
	// Observations are everything collected about the service except logs
	// (see get_logs), keyed by kind: container.state, container.config
	// (environment values with secrets masked), container.network,
	// container.events, host.facts …
	Observations map[string]any  `json:"observations,omitempty"`
	DependsOn    []EdgeView      `json:"depends_on,omitempty"`
	Dependents   []EdgeView      `json:"dependents,omitempty"`
	Findings     []model.Finding `json:"findings,omitempty"`
	// RecentLogs are the last lines collected; get_logs returns more.
	RecentLogs []LogLine `json:"recent_logs,omitempty"`
}

// EdgeView is a dependency seen from one service.
type EdgeView struct {
	Service    model.ServiceID  `json:"service"`
	Source     model.EdgeSource `json:"source"`
	Confidence model.Confidence `json:"confidence"`
	Evidence   string           `json:"evidence,omitempty"`
}

// LogsInput is the input of get_logs.
type LogsInput struct {
	ServiceInput
	Lines      int    `json:"lines,omitempty" jsonschema:"maximum number of lines to return, newest last. Default 200, maximum 500"`
	Grep       string `json:"grep,omitempty" jsonschema:"only lines matching this regular expression (RE2 syntax)"`
	IgnoreCase bool   `json:"ignore_case,omitempty" jsonschema:"match grep case-insensitively"`
}

// LogLine is one log or journal line.
type LogLine struct {
	At time.Time `json:"at"`
	// Source is stdout/stderr for containers, the unit or identifier for journal entries.
	Source string `json:"source,omitempty"`
	Text   string `json:"text"`
}

// LogsOutput is the output of get_logs.
type LogsOutput struct {
	Scope
	Service model.ServiceID `json:"service"`
	// Kind is "container logs" or "journal errors" (hosts and systemd units:
	// error-level entries only).
	Kind  string    `json:"kind"`
	Lines []LogLine `json:"lines"`
	// Collected is how many lines were collected in the window; Matched how
	// many matched grep. Lines holds the newest of them.
	Collected int `json:"collected"`
	Matched   int `json:"matched"`
	// Truncated is true when the window held more lines than were collected.
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
}

// DiagnoseInput is the input of diagnose.
type DiagnoseInput struct {
	ScopeInput
	MinSeverity string `json:"min_severity,omitempty" jsonschema:"leave out findings below this severity: info, warning, error or critical. Default warning"`
}

// DiagnoseOutput is the output of diagnose.
type DiagnoseOutput struct {
	Scope
	Summary string `json:"summary"`
	// RootCauses are the likely root causes, most impactful first.
	RootCauses []model.Finding `json:"root_causes,omitempty"`
	// Explained are findings that other findings likely explain.
	Explained []ExplainedFinding `json:"explained,omitempty"`
	// Unexplained are problems with no visible cause.
	Unexplained []model.Finding `json:"unexplained,omitempty"`
	// Hidden counts findings below min_severity.
	Hidden          int    `json:"hidden,omitempty"`
	ServicesChecked int    `json:"services_checked"`
	RulesChecked    int    `json:"rules_checked"`
	Note            string `json:"note"`
}

// ExplainedFinding is a finding that other findings likely explain; get_findings has it in full.
type ExplainedFinding struct {
	ID       string          `json:"id"`
	Title    string          `json:"title"`
	Severity model.Severity  `json:"severity"`
	Service  model.ServiceID `json:"service"`
	CausedBy []string        `json:"caused_by"`
	Why      []string        `json:"why,omitempty"`
}

// FindingsInput is the input of get_findings.
type FindingsInput struct {
	ScopeInput
	Service     string `json:"service,omitempty" jsonschema:"only findings on this service (ID or name)"`
	MinSeverity string `json:"min_severity,omitempty" jsonschema:"info, warning, error or critical. Default info (all)"`
	RuleID      string `json:"rule_id,omitempty" jsonschema:"only findings of this rule, e.g. redis.aof-corruption"`
}

// FindingsOutput is the output of get_findings.
type FindingsOutput struct {
	Scope
	Findings []model.Finding `json:"findings"`
}

// GraphInput is the input of get_dependency_graph.
type GraphInput struct {
	ScopeInput
	Service     string `json:"service,omitempty" jsonschema:"only edges that touch this service (ID or name)"`
	IncludeWeak bool   `json:"include_weak,omitempty" jsonschema:"also include low-confidence edges from shared Docker networks (always scans again)"`
}

// GraphOutput is the output of get_dependency_graph. An edge From → To means
// From depends on To.
type GraphOutput struct {
	Scope
	Services []ServiceSummary `json:"services"`
	Edges    []model.Edge     `json:"edges"`
}

// CompareInput is the input of compare_snapshots.
type CompareInput struct {
	From string `json:"from" jsonschema:"snapshot name from list_snapshots"`
	To   string `json:"to,omitempty" jsonschema:"second snapshot name; empty compares against a live scan of the first snapshot's targets"`
}

// SnapshotList is the output of list_snapshots.
type SnapshotList struct {
	Snapshots []SnapshotInfo `json:"snapshots"`
}

// Empty is the input of tools without arguments.
type Empty struct{}
