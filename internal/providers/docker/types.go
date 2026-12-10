package docker

// The types below mirror only the Docker Engine API fields StackDoctor reads.
// Unknown fields are ignored, which keeps us compatible across API versions.

// Version is the response of GET /version.
type Version struct {
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
	Os            string `json:"Os"`
	Arch          string `json:"Arch"`
	KernelVersion string `json:"KernelVersion"`
	Platform      struct {
		Name string `json:"Name"`
	} `json:"Platform"`
}

// ContainerSummary is one item of GET /containers/json.
type ContainerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
	Created int64             `json:"Created"`
}

// ContainerJSON is the subset of GET /containers/{id}/json we use.
type ContainerJSON struct {
	ID   string `json:"Id"`
	Name string `json:"Name"`
	// Image is the ID (sha256:…) of the image the container was created from.
	Image        string         `json:"Image"`
	RestartCount int            `json:"RestartCount"`
	State        ContainerState `json:"State"`
	Config       struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
		Tty    bool              `json:"Tty"`
		// Env feeds host references (graph.EnvReferences) and, for snapshots,
		// container.config, which the engine redacts before output.
		Env          []string            `json:"Env"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Cmd          []string            `json:"Cmd"`
		Entrypoint   []string            `json:"Entrypoint"`
		User         string              `json:"User"`
		Healthcheck  *HealthConfig       `json:"Healthcheck"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		NetworkMode       string `json:"NetworkMode"`
		Memory            int64  `json:"Memory"`
		MemoryReservation int64  `json:"MemoryReservation"`
		NanoCPUs          int64  `json:"NanoCpus"`
		CPUQuota          int64  `json:"CpuQuota"`
		CPUPeriod         int64  `json:"CpuPeriod"`
		CPUShares         int64  `json:"CpuShares"`
		PidsLimit         *int64 `json:"PidsLimit"`
		Privileged        bool   `json:"Privileged"`
	} `json:"HostConfig"`
	Mounts          []MountPoint `json:"Mounts"`
	NetworkSettings struct {
		// Ports maps "5432/tcp" to host bindings (nil when not published).
		Ports    map[string][]PortBinding    `json:"Ports"`
		Networks map[string]EndpointSettings `json:"Networks"`
	} `json:"NetworkSettings"`
}

// HealthConfig is a container's health check definition. Durations are in
// nanoseconds; zero means the default.
type HealthConfig struct {
	Test        []string `json:"Test"`
	Interval    int64    `json:"Interval"`
	Timeout     int64    `json:"Timeout"`
	StartPeriod int64    `json:"StartPeriod"`
	Retries     int      `json:"Retries"`
}

// MountPoint is one mount of an inspected container.
type MountPoint struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

// EndpointSettings is a container's attachment to one network.
type EndpointSettings struct {
	Aliases           []string `json:"Aliases"`
	DNSNames          []string `json:"DNSNames"` // API ≥ 1.44
	IPAddress         string   `json:"IPAddress"`
	GlobalIPv6Address string   `json:"GlobalIPv6Address"`
	Gateway           string   `json:"Gateway"`
}

// PortBinding is a host binding of a container port.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// ContainerState is the State object of an inspected container.
type ContainerState struct {
	Status     string  `json:"Status"`
	Running    bool    `json:"Running"`
	Restarting bool    `json:"Restarting"`
	OOMKilled  bool    `json:"OOMKilled"`
	Dead       bool    `json:"Dead"`
	ExitCode   int     `json:"ExitCode"`
	Error      string  `json:"Error"`
	Pid        int     `json:"Pid"`
	StartedAt  string  `json:"StartedAt"`
	FinishedAt string  `json:"FinishedAt"`
	Health     *Health `json:"Health"`
}

// Health is the health check state of a container.
type Health struct {
	Status        string      `json:"Status"`
	FailingStreak int         `json:"FailingStreak"`
	Log           []HealthLog `json:"Log"`
}

// HealthLog is one health probe result.
type HealthLog struct {
	Start    string `json:"Start"`
	End      string `json:"End"`
	ExitCode int    `json:"ExitCode"`
	Output   string `json:"Output"`
}
