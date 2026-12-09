package model

import "time"

// Observation kinds and their typed payloads. A payload type is part of the public
// JSON schema: renaming a field is a breaking change (bump SchemaVersion).
const (
	// ObsDockerEngine is a host-level observation describing the Docker daemon. Payload: DockerEngine.
	ObsDockerEngine = "docker.engine"
	// ObsContainerState is the runtime state of one container. Payload: ContainerState.
	ObsContainerState = "container.state"
)

// DockerEngine describes the Docker daemon StackDoctor connected to.
type DockerEngine struct {
	Context string `json:"context,omitempty"`
	Host    string `json:"host"`
	Source  string `json:"source"`
	// Via is the tunnel to the daemon when it is not local, e.g.
	// "ssh deploy@10.0.0.5:22 (socket forwarding)".
	Via        string `json:"via,omitempty"`
	Version    string `json:"version"`
	APIVersion string `json:"api_version"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Platform   string `json:"platform,omitempty"`
}

// ContainerState is the runtime state of a container.
type ContainerState struct {
	ContainerID string `json:"container_id"`
	// Status is created | running | paused | restarting | removing | exited | dead.
	Status        string     `json:"status"`
	Running       bool       `json:"running"`
	Restarting    bool       `json:"restarting"`
	OOMKilled     bool       `json:"oom_killed"`
	ExitCode      int        `json:"exit_code"`
	Error         string     `json:"error,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	RestartCount  int        `json:"restart_count"`
	RestartPolicy string     `json:"restart_policy,omitempty"`
	// Health is "" when the container has no health check, else starting | healthy | unhealthy.
	Health        string `json:"health,omitempty"`
	FailingStreak int    `json:"failing_streak,omitempty"`
	// LastProbeOutput is the (truncated) output of the latest health probe.
	LastProbeOutput string        `json:"last_probe_output,omitempty"`
	Ports           []PortMapping `json:"ports,omitempty"`
}

// PortMapping is a container port, optionally published on the host.
type PortMapping struct {
	ContainerPort uint16 `json:"container_port"`
	Protocol      string `json:"protocol"`
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      uint16 `json:"host_port,omitempty"`
}

// More observation kinds.
const (
	// ObsContainerLogs holds recent log lines of a container. Payload: ContainerLogs.
	ObsContainerLogs = "container.logs"
	// ObsContainerEvents holds recent lifecycle events of a container. Payload: ContainerEvents.
	ObsContainerEvents = "container.events"
)

// ContainerLogs are the most recent log lines of a container inside a time window.
type ContainerLogs struct {
	Since time.Time `json:"since"`
	// Tail is the maximum number of lines requested.
	Tail  int       `json:"tail"`
	Lines []LogLine `json:"lines"`
	// Truncated is true when the window held more lines than Tail, or lines were cut.
	Truncated bool `json:"truncated,omitempty"`
}

// LogLine is one log line. Text is always redacted.
type LogLine struct {
	At     time.Time `json:"at"`
	Stream string    `json:"stream"` // stdout | stderr
	Text   string    `json:"text"`
}

// ContainerEvents are lifecycle events of a container inside a time window.
//
// Since is when coverage actually starts. Docker only keeps its most recent 256
// events for replay, so on busy hosts (healthchecks emit exec_* events constantly)
// Since can be much later than the requested window. Absence of an event before
// Since means nothing. For history, use ContainerState (restart count, timestamps).
type ContainerEvents struct {
	Since  time.Time        `json:"since"`
	Until  time.Time        `json:"until"`
	Events []ContainerEvent `json:"events"`
	// Truncated is true when the requested window is not fully covered or more
	// events happened than were kept.
	Truncated bool `json:"truncated,omitempty"`
}

// ContainerEvent is one Docker container event.
type ContainerEvent struct {
	At time.Time `json:"at"`
	// Action is start | restart | die | oom | kill | stop | health_status.
	Action string `json:"action"`
	// ExitCode is set for "die" events.
	ExitCode *int `json:"exit_code,omitempty"`
	// Health is set for "health_status" events (healthy | unhealthy | starting).
	Health string `json:"health,omitempty"`
}

// Linux host observations (provider linux).
const (
	// ObsHostFacts is a point-in-time view of a Linux host. Payload: HostFacts.
	ObsHostFacts = "host.facts"
	// ObsHostJournal holds error-level journal entries in the window. Payload: HostJournal.
	ObsHostJournal = "host.journal"
)

// HostFacts describes a Linux host. A nil section was not collected; a
// capability gap says why.
type HostFacts struct {
	OS     string `json:"os,omitempty"`     // PRETTY_NAME from /etc/os-release
	Kernel string `json:"kernel,omitempty"` // e.g. "Linux 6.8.0-45-generic"
	Arch   string `json:"arch,omitempty"`
	CPUs   int    `json:"cpus,omitempty"`
	// UptimeSeconds is time since boot.
	UptimeSeconds int64         `json:"uptime_seconds,omitempty"`
	Load          *HostLoad     `json:"load,omitempty"`
	Memory        *HostMemory   `json:"memory,omitempty"`
	Pressure      *HostPressure `json:"pressure,omitempty"`
	// Filesystems are real filesystems only (no tmpfs, overlay, proc …).
	Filesystems []Filesystem `json:"filesystems,omitempty"`
	// Listeners are listening TCP sockets.
	Listeners []Listener `json:"listeners,omitempty"`
	// FailedUnits are systemd units in the failed state; empty when none
	// failed, nil when systemd was not queried.
	FailedUnits []SystemdUnit `json:"failed_units"`
}

// HostLoad is the load average from /proc/loadavg.
type HostLoad struct {
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

// HostMemory is from /proc/meminfo, in bytes.
type HostMemory struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapFreeBytes  uint64 `json:"swap_free_bytes"`
}

// HostPressure is Linux pressure stall information (/proc/pressure/*), the
// share of time tasks were stalled waiting for a resource. Kernel ≥ 4.20.
type HostPressure struct {
	CPU    *PSI `json:"cpu,omitempty"`
	Memory *PSI `json:"memory,omitempty"`
	IO     *PSI `json:"io,omitempty"`
}

// PSI holds stall percentages averaged over 10 s, 60 s and 300 s. "Some" means
// at least one task stalled; "full" means all non-idle tasks stalled.
type PSI struct {
	SomeAvg10  float64 `json:"some_avg10"`
	SomeAvg60  float64 `json:"some_avg60"`
	SomeAvg300 float64 `json:"some_avg300"`
	FullAvg10  float64 `json:"full_avg10"`
	FullAvg60  float64 `json:"full_avg60"`
	FullAvg300 float64 `json:"full_avg300"`
}

// Filesystem is one mounted filesystem from df. Inode fields are zero when the
// filesystem does not report inodes (e.g. btrfs).
type Filesystem struct {
	Device     string `json:"device"`
	Type       string `json:"type,omitempty"`
	Mount      string `json:"mount"`
	SizeBytes  uint64 `json:"size_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
	// UsePercent is df's Use%: used / (used + available), so it reaches 100
	// before the reserved blocks are gone.
	UsePercent  float64 `json:"use_percent"`
	Inodes      uint64  `json:"inodes,omitempty"`
	InodesUsed  uint64  `json:"inodes_used,omitempty"`
	InodesFree  uint64  `json:"inodes_free,omitempty"`
	InodeUsePct float64 `json:"inode_use_percent,omitempty"`
}

// Listener is a listening TCP socket. Process is empty when the user may not
// see other users' processes.
type Listener struct {
	Address string `json:"address"` // "0.0.0.0", "::", "127.0.0.1" …
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

// SystemdUnit is a unit from systemctl list-units.
type SystemdUnit struct {
	Name        string `json:"name"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description,omitempty"`
}

// HostJournal holds error-level (priority ≤ 3) journal entries.
type HostJournal struct {
	Since time.Time `json:"since"`
	// Limit is the maximum number of entries requested; Truncated is true when
	// it was reached, so older entries in the window were not read.
	Limit     int            `json:"limit"`
	Truncated bool           `json:"truncated,omitempty"`
	Entries   []JournalEntry `json:"entries"`
	// Partial is true when the user may only read part of the journal (not in
	// the adm or systemd-journal group).
	Partial bool `json:"partial,omitempty"`
}

// JournalEntry is one journal entry. Message is always redacted.
type JournalEntry struct {
	At         time.Time `json:"at"`
	Priority   int       `json:"priority"` // 0 emerg … 3 err
	Unit       string    `json:"unit,omitempty"`
	Identifier string    `json:"identifier,omitempty"` // SYSLOG_IDENTIFIER, e.g. "kernel"
	Message    string    `json:"message"`
}
