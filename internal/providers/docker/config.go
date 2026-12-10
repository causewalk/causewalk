package docker

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/stackdoctor/stackdoctor/internal/model"
)

// configOf extracts the deploy-relevant configuration of a container. Values
// are raw here; the engine redacts the observation before anything sees it.
func configOf(c ContainerJSON) model.ContainerConfig {
	cfg := model.ContainerConfig{
		Image:                  c.Config.Image,
		ImageID:                c.Image,
		Entrypoint:             c.Config.Entrypoint,
		Cmd:                    c.Config.Cmd,
		User:                   c.Config.User,
		MemoryLimitBytes:       c.HostConfig.Memory,
		MemoryReservationBytes: c.HostConfig.MemoryReservation,
		CPUShares:              c.HostConfig.CPUShares,
		Privileged:             c.HostConfig.Privileged,
	}
	switch {
	case c.HostConfig.NanoCPUs > 0:
		cfg.CPULimit = float64(c.HostConfig.NanoCPUs) / 1e9
	case c.HostConfig.CPUQuota > 0:
		period := c.HostConfig.CPUPeriod
		if period <= 0 {
			period = 100000 // the kernel's default CFS period
		}
		cfg.CPULimit = float64(c.HostConfig.CPUQuota) / float64(period)
	}
	if p := c.HostConfig.PidsLimit; p != nil && *p > 0 {
		cfg.PidsLimit = *p
	}
	if len(c.Config.Env) > 0 {
		cfg.Env = make(map[string]string, len(c.Config.Env))
		for _, kv := range c.Config.Env {
			k, v, _ := strings.Cut(kv, "=")
			if k != "" {
				cfg.Env[k] = v
			}
		}
	}
	cfg.JVM = jvmSettings(c.Config.Env, append(append([]string(nil), c.Config.Entrypoint...), c.Config.Cmd...))
	for _, m := range c.Mounts {
		src := m.Source
		if m.Type == "volume" && m.Name != "" {
			src = m.Name
		}
		cfg.Mounts = append(cfg.Mounts, model.Mount{Type: m.Type, Source: src, Destination: m.Destination, ReadOnly: !m.RW})
	}
	sort.Slice(cfg.Mounts, func(i, j int) bool { return cfg.Mounts[i].Destination < cfg.Mounts[j].Destination })
	if h := c.Config.Healthcheck; h != nil && len(h.Test) > 0 {
		cfg.Healthcheck = &model.HealthcheckConfig{
			Test:            h.Test,
			IntervalSeconds: float64(h.Interval) / 1e9,
			TimeoutSeconds:  float64(h.Timeout) / 1e9,
			StartSeconds:    float64(h.StartPeriod) / 1e9,
			Retries:         h.Retries,
		}
	}
	return cfg
}

var (
	xmx         = regexp.MustCompile(`(?:^|\s)-Xmx(\d+)([kKmMgGtT]?)(?:\s|$)`)
	maxRAMPct   = regexp.MustCompile(`(?:^|\s)-XX:MaxRAMPercentage=(\d+(?:\.\d+)?)(?:\s|$)`)
	javaEnvVars = []string{"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JAVA_OPTS"}
)

// jvmSettings finds Java heap flags: well-known variables first, then any
// other variable, then the command line. The JVM applies _JAVA_OPTIONS last,
// but containers almost always set only one of them.
func jvmSettings(env, argv []string) *model.JVMSettings {
	vars := map[string]string{}
	var names []string
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		vars[k] = v
		names = append(names, k)
	}
	sort.Strings(names)
	order := append([]string(nil), javaEnvVars...)
	for _, n := range names {
		if !slices.Contains(javaEnvVars, n) {
			order = append(order, n)
		}
	}
	for _, n := range order {
		if v, ok := vars[n]; ok {
			if j := parseJVM(v); j != nil {
				j.Source = "env " + n
				return j
			}
		}
	}
	if j := parseJVM(strings.Join(argv, " ")); j != nil {
		j.Source = "command"
		return j
	}
	return nil
}

func parseJVM(s string) *model.JVMSettings {
	var j model.JVMSettings
	if m := xmx.FindStringSubmatch(s); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err == nil {
			mult := map[string]int64{"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}[strings.ToLower(m[2])]
			j.MaxHeapBytes = n * mult
		}
	}
	if m := maxRAMPct.FindStringSubmatch(s); m != nil {
		j.MaxRAMPercentage, _ = strconv.ParseFloat(m[1], 64)
	}
	if j.MaxHeapBytes == 0 && j.MaxRAMPercentage == 0 {
		return nil
	}
	return &j
}
