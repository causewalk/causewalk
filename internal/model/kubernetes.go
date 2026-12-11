package model

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// KubernetesAccess makes a target a Kubernetes cluster, read with kubectl
// where the target's commands run (this machine or an SSH host).
type KubernetesAccess struct {
	// Context is the kubeconfig context; required, so a scan never depends
	// on the kubeconfig's current context.
	Context string `json:"context" yaml:"context"`
	// Namespaces limits the scan; empty means all namespaces.
	Namespaces []string `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
}

var (
	kubeContextPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$`)
	kubeLabelPattern   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// Validate checks the context and namespace names.
func (k KubernetesAccess) Validate() error {
	if k.Context == "" {
		return errors.New("kubernetes: context is required (a context name from `kubectl config get-contexts`)")
	}
	if !kubeContextPattern.MatchString(k.Context) {
		return fmt.Errorf("kubernetes: invalid context name %q", k.Context)
	}
	seen := map[string]bool{}
	for _, ns := range k.Namespaces {
		if !kubeLabelPattern.MatchString(ns) {
			return fmt.Errorf("kubernetes: invalid namespace %q", ns)
		}
		if seen[ns] {
			return fmt.Errorf("kubernetes: namespace %s is listed twice", ns)
		}
		seen[ns] = true
	}
	if len(k.Namespaces) > 50 {
		return errors.New("kubernetes: at most 50 namespaces; leave namespaces empty to scan all")
	}
	return nil
}

// ObsK8sWorkload is a Kubernetes workload with its pods and recent events
// (payload: K8sWorkload), keyed by the workload service.
const ObsK8sWorkload = "k8s.workload"

// K8sWorkload is what kubectl reports about one workload.
type K8sWorkload struct {
	Context   string `json:"context"`
	Namespace string `json:"namespace"`
	// Kind is Deployment, StatefulSet, DaemonSet, Job or Pod (a pod without
	// a controller).
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Desired, Ready, Available and Updated count replicas (DaemonSet:
	// scheduled nodes; Job: parallelism and active pods). Nil for bare pods.
	Desired    *int           `json:"desired,omitempty"`
	Ready      *int           `json:"ready,omitempty"`
	Available  *int           `json:"available,omitempty"`
	Updated    *int           `json:"updated,omitempty"`
	Conditions []K8sCondition `json:"conditions,omitempty"`
	Pods       []K8sPod       `json:"pods"`
	// Events are the window's events of the workload and its pods, newest last.
	Events []K8sEvent `json:"events,omitempty"`
	// WindowStart is the start of the scan's time window.
	WindowStart time.Time `json:"window_start"`
	// EventsSince is when event coverage starts: the window start, or the
	// oldest event the API server still keeps if later.
	EventsSince time.Time `json:"events_since"`
	// Dependencies are services the pod template's env vars point at,
	// resolved through Kubernetes Services.
	Dependencies []K8sDependency `json:"dependencies,omitempty"`
}

// K8sCondition is a status condition (Available, Progressing, PodScheduled…).
type K8sCondition struct {
	Type    string    `json:"type"`
	Status  string    `json:"status"`
	Reason  string    `json:"reason,omitempty"`
	Message string    `json:"message,omitempty"`
	Since   time.Time `json:"since,omitzero"`
}

// K8sPod is one pod of a workload. Succeeded pods are not listed.
type K8sPod struct {
	Name  string `json:"name"`
	Node  string `json:"node,omitempty"`
	Phase string `json:"phase"`
	// Reason and Message explain a phase, e.g. Evicted.
	Reason     string         `json:"reason,omitempty"`
	Message    string         `json:"message,omitempty"`
	Ready      bool           `json:"ready"`
	StartedAt  time.Time      `json:"started_at,omitzero"`
	Conditions []K8sCondition `json:"conditions,omitempty"`
	Containers []K8sContainer `json:"containers"`
}

// K8sContainer is a container (or init container) of a pod.
type K8sContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Init  bool   `json:"init,omitempty"`
	Ready bool   `json:"ready"`
	// RestartCount counts restarts since the pod started.
	RestartCount int `json:"restart_count"`
	// MemoryLimit is resources.limits.memory as written, e.g. "512Mi".
	MemoryLimit string `json:"memory_limit,omitempty"`
	// State is running, waiting or terminated; Reason and Message explain it.
	State          string          `json:"state"`
	Reason         string          `json:"reason,omitempty"`
	Message        string          `json:"message,omitempty"`
	ExitCode       *int            `json:"exit_code,omitempty"`
	StartedAt      time.Time       `json:"started_at,omitzero"`
	LastTerminated *K8sTermination `json:"last_terminated,omitempty"`
	Probes         []string        `json:"probes,omitempty"` // liveness, readiness, startup
}

// K8sTermination is how a container instance ended.
type K8sTermination struct {
	Reason     string    `json:"reason,omitempty"` // OOMKilled, Error, Completed…
	ExitCode   int       `json:"exit_code"`
	Message    string    `json:"message,omitempty"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

// K8sEvent is a Kubernetes event about the workload or one of its pods.
type K8sEvent struct {
	At      time.Time `json:"at"`
	Type    string    `json:"type"` // Normal | Warning
	Reason  string    `json:"reason"`
	Message string    `json:"message"`
	// Object is the involved object, e.g. "Pod/api-7d4b9c-x2x9z".
	Object string `json:"object"`
	Count  int    `json:"count,omitempty"`
}

// K8sDependency is a host reference resolved to a workload.
type K8sDependency struct {
	To ServiceID `json:"to"`
	// Where is the env var, e.g. "env DATABASE_URL of container api".
	Where string `json:"where"`
	Host  string `json:"host"`
	Port  uint16 `json:"port,omitempty"`
	// Via is the Kubernetes Service that selects the workload, "namespace/name".
	Via string `json:"via"`
}
