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
	Context    string `json:"context,omitempty"`
	Host       string `json:"host"`
	Source     string `json:"source"`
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
