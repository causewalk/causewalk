package kubernetes

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/discovery"
	"github.com/causewalk/causewalk/internal/graph"
	"github.com/causewalk/causewalk/internal/model"
)

// maxEventsPerWorkload bounds the events kept per workload (newest win).
const maxEventsPerWorkload = 30

// maxText bounds event and status messages.
const maxText = 500

// workload is a workload being assembled from the cluster's objects.
type workload struct {
	id       model.ServiceID
	key      string // namespace/Kind/name
	template podSpec
	labels   map[string]string // pod template labels, for Service selectors
	data     model.K8sWorkload
	pods     []pod
}

func objKey(ns, kind, name string) string { return ns + "/" + kind + "/" + name }

// ServiceName is a workload's service name: "<namespace>.<name>".
func ServiceName(namespace, name string) string { return namespace + "." + name }

// build groups the cluster's pods under their workloads. Workloads whose
// name does not fit a service ID are counted in skipped.
func build(target, context string, c cluster, now time.Time, window time.Duration) (ws []*workload, skipped int) {
	byKey := map[string]*workload{}
	add := func(ns, kind, name string, tmpl podTemplate) *workload {
		key := objKey(ns, kind, name)
		if w, ok := byKey[key]; ok {
			return w
		}
		id, err := model.NewServiceID(target, model.KindWorkload, ServiceName(ns, name))
		if err != nil {
			skipped++
			byKey[key] = nil
			return nil
		}
		w := &workload{id: id, key: key, template: tmpl.Spec, labels: tmpl.Metadata.Labels,
			data: model.K8sWorkload{Context: context, Namespace: ns, Kind: kind, Name: name, Pods: []model.K8sPod{}}}
		byKey[key] = w
		ws = append(ws, w)
		return w
	}

	deployments := map[string]bool{}
	for _, ctl := range c.controllers {
		w := add(ctl.Metadata.Namespace, ctl.Kind, ctl.Metadata.Name, ctl.Spec.Template)
		if w == nil {
			continue
		}
		if ctl.Kind == "Deployment" {
			deployments[ctl.Metadata.Namespace+"/"+ctl.Metadata.Name] = true
		}
		st := ctl.Status
		switch ctl.Kind {
		case "Deployment", "StatefulSet":
			desired := 1
			if ctl.Spec.Replicas != nil {
				desired = *ctl.Spec.Replicas
			}
			w.data.Desired, w.data.Ready, w.data.Available, w.data.Updated = &desired, orZero(st.ReadyReplicas), orZero(st.AvailableReplicas), orZero(st.UpdatedReplicas)
		case "DaemonSet":
			w.data.Desired, w.data.Ready, w.data.Available, w.data.Updated = orZero(st.DesiredNumberScheduled), orZero(st.NumberReady), orZero(st.NumberAvailable), orZero(st.UpdatedNumberScheduled)
		}
		w.data.Conditions = conditions(ctl.Status.Conditions)
	}

	for _, p := range c.pods {
		if p.Status.Phase == "Succeeded" {
			continue
		}
		ns := p.Metadata.Namespace
		kind, name := "Pod", p.Metadata.Name
		for _, o := range p.Metadata.OwnerReferences {
			if o.Controller == nil || !*o.Controller {
				continue
			}
			kind, name = o.Kind, o.Name
			if o.Kind == "ReplicaSet" {
				if hash := p.Metadata.Labels["pod-template-hash"]; hash != "" {
					if d, ok := strings.CutSuffix(o.Name, "-"+hash); ok && deployments[ns+"/"+d] {
						kind, name = "Deployment", d
					}
				}
			}
		}
		w := byKey[objKey(ns, kind, name)]
		if w == nil {
			if _, known := byKey[objKey(ns, kind, name)]; known {
				continue // skipped name
			}
			w = add(ns, kind, name, podTemplate{Metadata: p.Metadata, Spec: p.Spec})
			if w == nil {
				continue
			}
		}
		w.pods = append(w.pods, p)
		w.data.Pods = append(w.data.Pods, convertPod(p))
	}

	attachEvents(byKey, c.events, now, window)
	resolveDependencies(ws, c.services)
	sort.Slice(ws, func(i, j int) bool { return ws[i].id < ws[j].id })
	return ws, skipped
}

func orZero(p *int) *int {
	v := 0
	if p != nil {
		v = *p
	}
	return &v
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxText {
		return s
	}
	cut := maxText
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func conditions(cs []condition) []model.K8sCondition {
	var out []model.K8sCondition
	for _, c := range cs {
		out = append(out, model.K8sCondition{Type: c.Type, Status: c.Status, Reason: c.Reason, Message: clip(c.Message), Since: c.LastTransitionTime})
	}
	return out
}

func convertPod(p pod) model.K8sPod {
	kp := model.K8sPod{
		Name: p.Metadata.Name, Node: p.Spec.NodeName, Phase: p.Status.Phase,
		Reason: p.Status.Reason, Message: clip(p.Status.Message), StartedAt: p.Status.StartTime,
		Conditions: conditions(p.Status.Conditions), Containers: []model.K8sContainer{},
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" {
			kp.Ready = true
		}
	}
	add := func(specs []container, statuses []containerStatus, init bool) {
		for _, spec := range specs {
			kc := model.K8sContainer{Name: spec.Name, Image: spec.Image, Init: init, State: "waiting",
				MemoryLimit: spec.Resources.Limits["memory"]}
			for _, pr := range []struct {
				name string
				raw  []byte
			}{{"liveness", spec.LivenessProbe}, {"readiness", spec.ReadinessProbe}, {"startup", spec.StartupProbe}} {
				if len(pr.raw) > 0 && string(pr.raw) != "null" {
					kc.Probes = append(kc.Probes, pr.name)
				}
			}
			if i := slices.IndexFunc(statuses, func(s containerStatus) bool { return s.Name == spec.Name }); i >= 0 {
				s := statuses[i]
				kc.Ready, kc.RestartCount = s.Ready, s.RestartCount
				switch st := s.State; {
				case st.Running != nil:
					kc.State, kc.StartedAt = "running", st.Running.StartedAt
				case st.Terminated != nil:
					code := st.Terminated.ExitCode
					kc.State, kc.Reason, kc.Message, kc.ExitCode = "terminated", st.Terminated.Reason, clip(st.Terminated.Message), &code
					kc.StartedAt = st.Terminated.StartedAt
				case st.Waiting != nil:
					kc.Reason, kc.Message = st.Waiting.Reason, clip(st.Waiting.Message)
				}
				if lt := s.LastState.Terminated; lt != nil {
					kc.LastTerminated = &model.K8sTermination{Reason: lt.Reason, ExitCode: lt.ExitCode, Message: clip(lt.Message),
						StartedAt: lt.StartedAt, FinishedAt: lt.FinishedAt}
				}
			}
			kp.Containers = append(kp.Containers, kc)
		}
	}
	add(p.Spec.InitContainers, p.Status.InitContainerStatuses, true)
	add(p.Spec.Containers, p.Status.ContainerStatuses, false)
	return kp
}

// attachEvents gives each workload the window's events about itself and its
// pods. Events of pods that are gone (a crashed pod replaced by a new one)
// are matched by the pod-name prefix of Deployments and StatefulSets.
func attachEvents(byKey map[string]*workload, events []event, now time.Time, window time.Duration) {
	since := now.Add(-window)
	podOwner := map[string]*workload{}
	for _, w := range byKey {
		if w == nil {
			continue
		}
		w.data.EventsSince, w.data.WindowStart = since, since
		for _, p := range w.pods {
			podOwner[p.Metadata.Namespace+"/"+p.Metadata.Name] = w
		}
	}
	var oldest time.Time
	for _, e := range events {
		if at := e.at(); !at.IsZero() && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	for _, e := range events {
		at := e.at()
		if at.Before(since) {
			continue
		}
		ns, kind, name := e.InvolvedObject.Namespace, e.InvolvedObject.Kind, e.InvolvedObject.Name
		var w *workload
		switch kind {
		case "Pod":
			w = podOwner[ns+"/"+name]
			if w == nil {
				w = ownerByPrefix(byKey, ns, name)
			}
		case "ReplicaSet":
			w = ownerByPrefix(byKey, ns, name)
		default:
			w = byKey[objKey(ns, kind, name)]
		}
		if w == nil {
			continue
		}
		w.data.Events = append(w.data.Events, model.K8sEvent{At: at, Type: e.Type, Reason: e.Reason,
			Message: clip(e.Message), Object: kind + "/" + name, Count: e.count()})
	}
	for _, w := range byKey {
		if w == nil {
			continue
		}
		// The API server keeps events for a limited time (1h by default):
		// with events, coverage starts at the oldest one still kept.
		if !oldest.IsZero() && oldest.After(since) && len(events) > 0 {
			w.data.EventsSince = oldest
		}
		sort.SliceStable(w.data.Events, func(i, j int) bool { return w.data.Events[i].At.Before(w.data.Events[j].At) })
		if n := len(w.data.Events); n > maxEventsPerWorkload {
			w.data.Events = w.data.Events[n-maxEventsPerWorkload:]
		}
	}
}

// ownerByPrefix finds the Deployment or StatefulSet whose pods (or
// ReplicaSets) are named "<name>-…".
func ownerByPrefix(byKey map[string]*workload, ns, name string) *workload {
	var best *workload
	for _, w := range byKey {
		if w == nil || w.data.Namespace != ns || (w.data.Kind != "Deployment" && w.data.Kind != "StatefulSet" && w.data.Kind != "DaemonSet") {
			continue
		}
		if strings.HasPrefix(name, w.data.Name+"-") && (best == nil || len(w.data.Name) > len(best.data.Name)) {
			best = w
		}
	}
	return best
}

// resolveDependencies turns the literal env values of each workload's pod
// template into dependencies on the workloads a Kubernetes Service selects.
func resolveDependencies(ws []*workload, services []service) {
	svcByKey := map[string]service{}
	for _, s := range services {
		svcByKey[s.Metadata.Namespace+"/"+s.Metadata.Name] = s
	}
	for _, w := range ws {
		seen := map[string]bool{}
		for _, c := range w.template.Containers {
			var env []string
			for _, e := range c.Env {
				if e.Value != "" && len(e.ValueFrom) == 0 {
					env = append(env, e.Name+"="+e.Value)
				}
			}
			for _, ref := range graph.EnvReferences(env) {
				svc, ok := lookupService(svcByKey, w.data.Namespace, ref.Host)
				if !ok || len(svc.Spec.Selector) == 0 {
					continue
				}
				for _, to := range ws {
					if to == w || to.data.Namespace != svc.Metadata.Namespace || !selects(svc.Spec.Selector, to.labels) {
						continue
					}
					k := string(to.id) + "|" + ref.Where
					if seen[k] {
						continue
					}
					seen[k] = true
					w.data.Dependencies = append(w.data.Dependencies, model.K8sDependency{
						To: to.id, Where: fmt.Sprintf("env %s of container %s", ref.Where, c.Name), Host: ref.Host, Port: ref.Port,
						Via: svc.Metadata.Namespace + "/" + svc.Metadata.Name,
					})
				}
			}
		}
	}
}

// lookupService resolves a host name as cluster DNS does: svc, svc.ns,
// svc.ns.svc[.domain], and pod.svc.ns.svc[.domain] for headless Services.
func lookupService(svcs map[string]service, ns, host string) (service, bool) {
	l := strings.Split(strings.TrimSuffix(host, "."), ".")
	try := func(name, namespace string) (service, bool) {
		s, ok := svcs[namespace+"/"+name]
		return s, ok
	}
	switch {
	case len(l) == 1:
		return try(l[0], ns)
	case len(l) == 2 || l[2] == "svc":
		if s, ok := try(l[0], l[1]); ok {
			return s, true
		}
	}
	if len(l) >= 4 && l[3] == "svc" {
		return try(l[1], l[2])
	}
	return service{}, false
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// service returns the model service of a workload.
func (w *workload) service(target string) model.Service {
	image := ""
	if len(w.template.Containers) > 0 {
		image = w.template.Containers[0].Image
	}
	typ, src := discovery.Classify(image, w.labels)
	meta := map[string]any{"namespace": w.data.Namespace, "workload_kind": w.data.Kind, "context": w.data.Context}
	return model.Service{ID: w.id, Target: target, Name: ServiceName(w.data.Namespace, w.data.Name), Kind: model.KindWorkload,
		Type: typ, TypeSource: src, Image: image, Labels: maps.Clone(w.labels), Meta: meta}
}
