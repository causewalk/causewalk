package kubernetes

import (
	"encoding/json"
	"fmt"
	"time"
)

// The subset of the Kubernetes API objects the provider reads, as
// `kubectl get -o json` prints them. Unknown fields are ignored.

type list struct {
	Kind  string            `json:"kind"`
	Items []json.RawMessage `json:"items"`
}

type typeMeta struct {
	Kind string `json:"kind"`
}

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	Labels            map[string]string `json:"labels"`
	OwnerReferences   []ownerRef        `json:"ownerReferences"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
}

type ownerRef struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller"`
}

type condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Env   []struct {
		Name      string          `json:"name"`
		Value     string          `json:"value"`
		ValueFrom json.RawMessage `json:"valueFrom"`
	} `json:"env"`
	Resources struct {
		Limits map[string]string `json:"limits"`
	} `json:"resources"`
	LivenessProbe  json.RawMessage `json:"livenessProbe"`
	ReadinessProbe json.RawMessage `json:"readinessProbe"`
	StartupProbe   json.RawMessage `json:"startupProbe"`
}

type podSpec struct {
	NodeName       string      `json:"nodeName"`
	Containers     []container `json:"containers"`
	InitContainers []container `json:"initContainers"`
}

type podTemplate struct {
	Metadata objectMeta `json:"metadata"`
	Spec     podSpec    `json:"spec"`
}

type containerState struct {
	Waiting *struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"waiting"`
	Running *struct {
		StartedAt time.Time `json:"startedAt"`
	} `json:"running"`
	Terminated *terminated `json:"terminated"`
}

type terminated struct {
	Reason     string    `json:"reason"`
	ExitCode   int       `json:"exitCode"`
	Message    string    `json:"message"`
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
}

type containerStatus struct {
	Name         string         `json:"name"`
	Image        string         `json:"image"`
	Ready        bool           `json:"ready"`
	RestartCount int            `json:"restartCount"`
	State        containerState `json:"state"`
	LastState    containerState `json:"lastState"`
}

type pod struct {
	Metadata objectMeta `json:"metadata"`
	Spec     podSpec    `json:"spec"`
	Status   struct {
		Phase                 string            `json:"phase"`
		Reason                string            `json:"reason"`
		Message               string            `json:"message"`
		StartTime             time.Time         `json:"startTime"`
		Conditions            []condition       `json:"conditions"`
		ContainerStatuses     []containerStatus `json:"containerStatuses"`
		InitContainerStatuses []containerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

// controller is a Deployment, StatefulSet, DaemonSet or Job.
type controller struct {
	Kind     string     `json:"kind"`
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Replicas    *int        `json:"replicas"`
		Parallelism *int        `json:"parallelism"`
		Template    podTemplate `json:"template"`
	} `json:"spec"`
	Status struct {
		ReadyReplicas          *int        `json:"readyReplicas"`
		AvailableReplicas      *int        `json:"availableReplicas"`
		UpdatedReplicas        *int        `json:"updatedReplicas"`
		DesiredNumberScheduled *int        `json:"desiredNumberScheduled"`
		NumberReady            *int        `json:"numberReady"`
		NumberAvailable        *int        `json:"numberAvailable"`
		UpdatedNumberScheduled *int        `json:"updatedNumberScheduled"`
		Active                 *int        `json:"active"`
		Conditions             []condition `json:"conditions"`
	} `json:"status"`
}

type service struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Port int `json:"port"`
		} `json:"ports"`
	} `json:"spec"`
}

type event struct {
	Metadata       objectMeta `json:"metadata"`
	InvolvedObject struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"involvedObject"`
	Reason         string    `json:"reason"`
	Message        string    `json:"message"`
	Type           string    `json:"type"`
	Count          int       `json:"count"`
	LastTimestamp  time.Time `json:"lastTimestamp"`
	FirstTimestamp time.Time `json:"firstTimestamp"`
	EventTime      time.Time `json:"eventTime"`
	Series         *struct {
		Count            int       `json:"count"`
		LastObservedTime time.Time `json:"lastObservedTime"`
	} `json:"series"`
}

// at is when the event last happened.
func (e event) at() time.Time {
	switch {
	case e.Series != nil && !e.Series.LastObservedTime.IsZero():
		return e.Series.LastObservedTime
	case !e.LastTimestamp.IsZero():
		return e.LastTimestamp
	case !e.EventTime.IsZero():
		return e.EventTime
	}
	return e.Metadata.CreationTimestamp
}

func (e event) count() int {
	if e.Series != nil && e.Series.Count > e.Count {
		return e.Series.Count
	}
	return e.Count
}

// cluster is what one or more `kubectl get` calls returned.
type cluster struct {
	pods        []pod
	controllers []controller
	services    []service
	events      []event
}

// parseList adds a `kubectl get -o json` list to c.
func (c *cluster) parseList(b []byte) error {
	var l list
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("parse kubectl output: %w", err)
	}
	for _, raw := range l.Items {
		var tm typeMeta
		if err := json.Unmarshal(raw, &tm); err != nil {
			return fmt.Errorf("parse kubectl output: %w", err)
		}
		var err error
		switch tm.Kind {
		case "Pod":
			var p pod
			if err = json.Unmarshal(raw, &p); err == nil {
				c.pods = append(c.pods, p)
			}
		case "Deployment", "StatefulSet", "DaemonSet", "Job":
			var w controller
			if err = json.Unmarshal(raw, &w); err == nil {
				c.controllers = append(c.controllers, w)
			}
		case "Service":
			var s service
			if err = json.Unmarshal(raw, &s); err == nil {
				c.services = append(c.services, s)
			}
		case "Event":
			var e event
			if err = json.Unmarshal(raw, &e); err == nil {
				c.events = append(c.events, e)
			}
		}
		if err != nil {
			return fmt.Errorf("parse %s: %w", tm.Kind, err)
		}
	}
	return nil
}
