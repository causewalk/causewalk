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
