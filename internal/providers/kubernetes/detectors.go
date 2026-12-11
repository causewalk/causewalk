package kubernetes

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Detectors returns the kubernetes provider's detectors. They read the
// k8s.workload observation; pod and container states do not fit the YAML DSL.
// Log rules (written for containers) run on workloads' pod logs unchanged.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{CrashLoop{}, ImagePull{}, ConfigError{}, OOMKilled{}, ProbeFailing{}, Unschedulable{}, ReplicasUnavailable{}}
}

const source = "builtin:go/internal/providers/kubernetes/detectors.go"

// maxEvidencePods bounds the pods cited per finding.
const maxEvidencePods = 3

var tags = []string{"kubernetes"}

func finding(info diagnostics.DetectorInfo, sev model.Severity, id model.ServiceID, title string, ev []model.Evidence, rec, verify []model.Step) model.Finding {
	return model.Finding{
		ID: model.FindingID(info.ID, []model.ServiceID{id}), RuleID: info.ID, Title: title,
		Severity: sev, Confidence: info.Confidence, Role: info.Role, Services: []model.ServiceID{id},
		Evidence: ev, Recommendation: rec, Verification: verify,
	}
}

func workloads(s *diagnostics.Snapshot) []model.ServiceID {
	ids := make([]model.ServiceID, 0, len(s.K8s))
	for id := range s.K8s {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// kubectl renders a read-only command for the user to run.
func kubectl(w model.K8sWorkload, args string) string {
	return fmt.Sprintf("kubectl --context=%s -n %s %s", w.Context, w.Namespace, args)
}

func workloadRef(w model.K8sWorkload) string {
	if w.Kind == "Pod" {
		return "pod/" + w.Name
	}
	return strings.ToLower(w.Kind) + "/" + w.Name
}

// podContainer is a container of a pod matched by a detector.
type podContainer struct {
	pod model.K8sPod
	c   model.K8sContainer
}

// matching lists pods' containers for which keep holds, problem order kept.
func matching(w model.K8sWorkload, keep func(model.K8sPod, model.K8sContainer) bool) []podContainer {
	var out []podContainer
	for _, p := range w.Pods {
		for _, c := range p.Containers {
			if keep(p, c) {
				out = append(out, podContainer{p, c})
			}
		}
	}
	return out
}

func containerName(pc podContainer) string {
	kind := "container"
	if pc.c.Init {
		kind = "init container"
	}
	return fmt.Sprintf("pod %s %s %s", pc.pod.Name, kind, pc.c.Name)
}

func lastExit(t *model.K8sTermination) string {
	if t == nil {
		return ""
	}
	s := fmt.Sprintf("; last exit code %d", t.ExitCode)
	if t.Reason != "" {
		s += " (" + t.Reason + ")"
	}
	if !t.FinishedAt.IsZero() {
		s += " at " + t.FinishedAt.UTC().Format(time.RFC3339)
	}
	if t.Message != "" {
		s += ": " + t.Message
	}
	return s
}

// citePods turns matches into evidence, at most maxEvidencePods pods.
func citePods(id model.ServiceID, at time.Time, ms []podContainer, text func(podContainer) string) []model.Evidence {
	var ev []model.Evidence
	for i, m := range ms {
		if i == maxEvidencePods {
			ev = append(ev, model.Evidence{Service: id, Source: "state", At: at, Text: fmt.Sprintf("… and %d more", len(ms)-i)})
			break
		}
		ev = append(ev, model.Evidence{Service: id, Source: "state", At: at, Text: text(m)})
	}
	return ev
}

// citeEvents adds the newest events whose reason is in reasons and whose
// message contains one of contains (if given), at most n.
func citeEvents(id model.ServiceID, w model.K8sWorkload, n int, reasons []string, contains ...string) []model.Evidence {
	var ev []model.Evidence
	for i := len(w.Events) - 1; i >= 0 && len(ev) < n; i-- {
		e := w.Events[i]
		if !slices.Contains(reasons, e.Reason) {
			continue
		}
		if len(contains) > 0 && !slices.ContainsFunc(contains, func(c string) bool { return strings.Contains(e.Message, c) }) {
			continue
		}
		text := fmt.Sprintf("%s %s %s: %s", e.Type, e.Reason, e.Object, e.Message)
		if e.Count > 1 {
			text += fmt.Sprintf(" (×%d)", e.Count)
		}
		ev = append(ev, model.Evidence{Service: id, Source: "events", At: e.At, Text: text})
	}
	slices.Reverse(ev)
	return ev
}

// ---------------------------------------------------------------------------

// CrashLoop reports containers in CrashLoopBackOff.
type CrashLoop struct{}

// Info implements diagnostics.Detector.
func (CrashLoop) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.crash-loop", Name: "Container keeps crashing (CrashLoopBackOff)",
		Description: "A container is waiting in CrashLoopBackOff: it started and exited repeatedly, and the kubelet now waits " +
			"longer before each restart. The reason is in the previous instance's logs and last exit code; OOMKilled, " +
			"probe failures or a failing dependency found by other detectors explain it.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleSymptom,
		Tags: slices.Concat(tags, []string{"restart"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d CrashLoop) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		ms := matching(w, func(_ model.K8sPod, c model.K8sContainer) bool {
			return c.State == "waiting" && c.Reason == "CrashLoopBackOff"
		})
		if len(ms) == 0 {
			continue
		}
		ev := citePods(id, o.At, ms, func(m podContainer) string {
			return fmt.Sprintf("%s: CrashLoopBackOff, %d restarts%s", containerName(m), m.c.RestartCount, lastExit(m.c.LastTerminated))
		})
		ev = append(ev, citeEvents(id, w, 2, []string{"BackOff"})...)
		m := ms[0]
		out = append(out, finding(info, info.Severity, id, fmt.Sprintf("Container %s keeps crashing (CrashLoopBackOff)", m.c.Name), ev,
			[]model.Step{
				{Text: "Read the end of the crashed instance's output; it usually names the reason.", Command: kubectl(w, fmt.Sprintf("logs %s -c %s --previous --tail=100", m.pod.Name, m.c.Name))},
				{Text: "Check the last state, exit code and events of the pod (exit code 137 with OOMKilled: memory limit; 1: application error; 126/127: command not found).", Command: kubectl(w, "describe pod "+m.pod.Name)},
				{Text: "Fix the cause (configuration, a missing dependency, the memory limit) in the manifest and roll it out the usual way; deleting the pod alone only restarts the loop."},
			},
			[]model.Step{{Text: "The container is running and its restart count stops growing.", Command: kubectl(w, "get pods -o wide")}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// ImagePull reports containers that cannot pull their image.
type ImagePull struct{}

var pullReasons = []string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}

// Info implements diagnostics.Detector.
func (ImagePull) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.image-pull-failed", Name: "Image cannot be pulled",
		Description: "A container waits in ErrImagePull or ImagePullBackOff: the image name or tag does not exist, the " +
			"registry refuses the node's credentials (imagePullSecrets), or the node cannot reach the registry.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: slices.Concat(tags, []string{"image"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d ImagePull) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		ms := matching(w, func(_ model.K8sPod, c model.K8sContainer) bool {
			return c.State == "waiting" && slices.Contains(pullReasons, c.Reason)
		})
		if len(ms) == 0 {
			continue
		}
		ev := citePods(id, o.At, ms, func(m podContainer) string {
			t := fmt.Sprintf("%s: %s for image %s", containerName(m), m.c.Reason, m.c.Image)
			if m.c.Message != "" {
				t += ": " + m.c.Message
			}
			return t
		})
		ev = append(ev, citeEvents(id, w, 2, []string{"Failed"}, "pull", "image")...)
		m := ms[0]
		out = append(out, finding(info, info.Severity, id, "Image "+m.c.Image+" cannot be pulled", ev,
			[]model.Step{
				{Text: "Read the pull error in the pod's events: \"not found\" means a wrong name or tag, \"unauthorized\"/\"denied\" missing or wrong imagePullSecrets, a timeout or DNS error that nodes cannot reach the registry.", Command: kubectl(w, "describe pod "+m.pod.Name)},
				{Text: "Check that the image and tag exist in the registry (from a machine with registry access).", Command: "docker manifest inspect " + m.c.Image},
				{Text: "Check the imagePullSecrets the pod uses and that the secret exists in the namespace.", Command: kubectl(w, "get "+workloadRef(w)+" -o jsonpath='{.spec.template.spec.imagePullSecrets}'")},
				{Text: "Correct the image reference or the pull secret in the manifest and roll it out the usual way."},
			},
			[]model.Step{{Text: "The pods leave ImagePullBackOff and start.", Command: kubectl(w, "get pods")}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// ConfigError reports containers that cannot be created from their
// configuration (missing Secret or ConfigMap, bad mounts).
type ConfigError struct{}

var configReasons = []string{"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}

// Info implements diagnostics.Detector.
func (ConfigError) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.container-config-error", Name: "Container cannot be created from its configuration",
		Description: "A container waits in CreateContainerConfigError, CreateContainerError or RunContainerError, or a " +
			"volume cannot be mounted (FailedMount): usually a Secret, ConfigMap or key the pod refers to does not exist.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: slices.Concat(tags, []string{"config"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d ConfigError) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		ms := matching(w, func(_ model.K8sPod, c model.K8sContainer) bool {
			return c.State == "waiting" && slices.Contains(configReasons, c.Reason)
		})
		creating := matching(w, func(p model.K8sPod, c model.K8sContainer) bool {
			return p.Phase == "Pending" && c.State == "waiting" && c.Reason == "ContainerCreating"
		})
		mount := citeEvents(id, w, 2, []string{"FailedMount"})
		if len(ms) == 0 && (len(creating) == 0 || len(mount) == 0) {
			continue
		}
		ev := citePods(id, o.At, ms, func(m podContainer) string {
			t := fmt.Sprintf("%s: %s", containerName(m), m.c.Reason)
			if m.c.Message != "" {
				t += ": " + m.c.Message
			}
			return t
		})
		pod := ""
		switch {
		case len(ms) > 0:
			pod = ms[0].pod.Name
		default:
			pod = creating[0].pod.Name
			ev = append(ev, model.Evidence{Service: id, Source: "state", At: o.At, Text: fmt.Sprintf("pod %s is still ContainerCreating", pod)})
		}
		ev = append(ev, mount...)
		out = append(out, finding(info, info.Severity, id, "Container cannot be created from its configuration", ev,
			[]model.Step{
				{Text: "Read the error: it names the missing Secret, ConfigMap, key or volume.", Command: kubectl(w, "describe pod "+pod)},
				{Text: "Check that the Secrets and ConfigMaps the pod refers to exist in the namespace.", Command: kubectl(w, "get secrets,configmaps")},
				{Text: "Create the missing object or correct the reference in the manifest, then roll it out the usual way."},
			},
			[]model.Step{{Text: "The pods start and their containers are running.", Command: kubectl(w, "get pods")}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// OOMKilled reports containers killed for exceeding their memory limit.
type OOMKilled struct{}

// Info implements diagnostics.Detector.
func (OOMKilled) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.oom-killed", Name: "Container killed for exceeding its memory limit",
		Description: "A container instance ended with reason OOMKilled (exit code 137) in the time window, or is " +
			"crash-looping after one: it used more memory than its limit, or the node ran out of memory.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: slices.Concat(tags, []string{"memory", "resources"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d OOMKilled) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		ms := matching(w, func(_ model.K8sPod, c model.K8sContainer) bool {
			t := oomEnd(c)
			return t != nil && (!t.FinishedAt.Before(w.WindowStart) || c.Reason == "CrashLoopBackOff")
		})
		if len(ms) == 0 {
			continue
		}
		ev := citePods(id, o.At, ms, func(m podContainer) string {
			t := oomEnd(m.c)
			limit := "no memory limit (the node ran out of memory)"
			if m.c.MemoryLimit != "" {
				limit = "memory limit " + m.c.MemoryLimit
			}
			at := ""
			if !t.FinishedAt.IsZero() {
				at = " at " + t.FinishedAt.UTC().Format(time.RFC3339)
			}
			return fmt.Sprintf("%s: OOMKilled (exit code %d)%s, %s, %d restarts", containerName(m), t.ExitCode, at, limit, m.c.RestartCount)
		})
		m := ms[0]
		out = append(out, finding(info, info.Severity, id, fmt.Sprintf("Container %s was killed for exceeding its memory limit", m.c.Name), ev,
			[]model.Step{
				{Text: "Compare the container's memory use with its limit (needs metrics-server).", Command: kubectl(w, "top pod --containers")},
				{Text: "Check whether the application's own memory settings (JVM -Xmx, worker counts, cache sizes) fit inside the limit; runtimes that size themselves from the host, not the cgroup, exceed it."},
				{Text: "Raise resources.limits.memory (and requests) in the manifest if the workload legitimately needs more, or fix the leak; then roll it out the usual way."},
			},
			[]model.Step{{Text: "The container keeps running and its last state no longer shows OOMKilled.", Command: kubectl(w, "describe pod "+m.pod.Name)}},
		))
	}
	return out
}

func oomEnd(c model.K8sContainer) *model.K8sTermination {
	if c.State == "terminated" && c.Reason == "OOMKilled" {
		code := 137
		if c.ExitCode != nil {
			code = *c.ExitCode
		}
		return &model.K8sTermination{Reason: c.Reason, ExitCode: code}
	}
	if c.LastTerminated != nil && c.LastTerminated.Reason == "OOMKilled" {
		return c.LastTerminated
	}
	return nil
}

// ---------------------------------------------------------------------------

// ProbeFailing reports failing liveness, readiness or startup probes.
type ProbeFailing struct{}

// Info implements diagnostics.Detector.
func (ProbeFailing) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.probe-failing", Name: "Health probe failing",
		Description: "Unhealthy events in the time window: a failing liveness or startup probe makes the kubelet restart " +
			"the container (error); a failing readiness probe takes the pod out of its Services (warning). The probe can be " +
			"wrong (path, port, timeout too short) or the application really unhealthy, e.g. because a dependency is down.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleEither,
		Tags: slices.Concat(tags, []string{"health"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d ProbeFailing) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		kinds := map[string]bool{}
		for _, e := range w.Events {
			if e.Reason != "Unhealthy" || e.At.Before(w.WindowStart) {
				continue
			}
			for _, k := range []string{"Liveness", "Readiness", "Startup"} {
				if strings.HasPrefix(e.Message, k+" probe") {
					kinds[k] = true
				}
			}
		}
		if len(kinds) == 0 {
			continue
		}
		sev, what := model.SeverityWarning, "Readiness probe failing: pods are taken out of their Services"
		if kinds["Liveness"] || kinds["Startup"] {
			sev, what = model.SeverityError, "Liveness probe failing: containers are restarted"
			if !kinds["Liveness"] {
				what = "Startup probe failing: containers are restarted"
			}
		}
		ev := citeEvents(id, w, 3, []string{"Unhealthy"})
		ev = append(ev, citeEvents(id, w, 1, []string{"Killing"}, "probe")...)
		out = append(out, finding(info, sev, id, what, ev,
			[]model.Step{
				{Text: "See which probe fails and with what (HTTP status, timeout, connection refused).", Command: kubectl(w, "describe "+workloadRef(w))},
				{Text: "Check the probe's path, port and timeouts against what the application serves; a slow start needs a startupProbe or a longer initialDelaySeconds, not a looser liveness probe."},
				{Text: "If the probe is right, the application is unhealthy: read its logs and check its dependencies (other findings on the dependencies of this workload)."},
			},
			[]model.Step{{Text: "No new Unhealthy events, and the pods are Ready.", Command: kubectl(w, "get events --field-selector reason=Unhealthy")}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// Unschedulable reports pods no node can take.
type Unschedulable struct{}

// Info implements diagnostics.Detector.
func (Unschedulable) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.unschedulable", Name: "Pod cannot be scheduled",
		Description: "A pod is Pending because the scheduler finds no node for it: not enough CPU or memory for its " +
			"requests, taints it does not tolerate, node selectors or affinity no node matches, or unbound volumes.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleCause,
		Tags: slices.Concat(tags, []string{"scheduling", "resources"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d Unschedulable) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		var ev []model.Evidence
		first := ""
		n := 0
		for _, p := range w.Pods {
			if p.Phase != "Pending" {
				continue
			}
			for _, c := range p.Conditions {
				if c.Type != "PodScheduled" || c.Status != "False" || c.Reason != "Unschedulable" {
					continue
				}
				n++
				if first == "" {
					first = p.Name
				}
				if n <= maxEvidencePods {
					ev = append(ev, model.Evidence{Service: id, Source: "state", At: o.At, Text: fmt.Sprintf("pod %s Pending, unschedulable: %s", p.Name, c.Message)})
				}
			}
		}
		if n == 0 {
			continue
		}
		if n > maxEvidencePods {
			ev = append(ev, model.Evidence{Service: id, Source: "state", At: o.At, Text: fmt.Sprintf("… and %d more", n-maxEvidencePods)})
		}
		ev = append(ev, citeEvents(id, w, 1, []string{"FailedScheduling"})...)
		out = append(out, finding(info, info.Severity, id, fmt.Sprintf("%d pod(s) cannot be scheduled", n), ev,
			[]model.Step{
				{Text: "Read the scheduler's reason: \"Insufficient cpu/memory\", \"untolerated taint\", \"didn't match node affinity/selector\" or \"unbound PersistentVolumeClaims\".", Command: kubectl(w, "describe pod "+first)},
				{Text: "Compare the pod's requests with what nodes have free.", Command: "kubectl --context=" + w.Context + " describe nodes | grep -A8 'Allocated resources'"},
				{Text: "Lower the requests, add capacity (or let the cluster autoscaler do it), or correct the selector, affinity or tolerations in the manifest."},
			},
			[]model.Step{{Text: "The pods are scheduled and leave Pending.", Command: kubectl(w, "get pods -o wide")}},
		))
	}
	return out
}

// ---------------------------------------------------------------------------

// ReplicasUnavailable reports workloads with fewer available replicas than desired.
type ReplicasUnavailable struct{}

// Info implements diagnostics.Detector.
func (ReplicasUnavailable) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "kubernetes.replicas-unavailable", Name: "Workload has unavailable replicas",
		Description: "A Deployment, StatefulSet or DaemonSet has fewer available replicas than desired (error when none " +
			"is available), or its rollout exceeded its progress deadline. This is what users notice; findings on its " +
			"pods or dependencies usually explain it.",
		Severity: model.SeverityError, Confidence: model.ConfidenceHigh, Role: model.RoleSymptom,
		Tags: slices.Concat(tags, []string{"availability"}), Source: source,
	}
}

// Detect implements diagnostics.Detector.
func (d ReplicasUnavailable) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, id := range workloads(s) {
		o := s.K8s[id]
		w := o.Data
		if w.Desired == nil || w.Available == nil || *w.Desired == 0 {
			continue
		}
		var stuck *model.K8sCondition
		for i, c := range w.Conditions {
			if c.Type == "Progressing" && c.Status == "False" && c.Reason == "ProgressDeadlineExceeded" {
				stuck = &w.Conditions[i]
			}
		}
		if *w.Available >= *w.Desired && stuck == nil {
			continue
		}
		sev := model.SeverityWarning
		if *w.Available == 0 {
			sev = model.SeverityError
		}
		text := fmt.Sprintf("%s: %d of %d replicas available", workloadRef(w), *w.Available, *w.Desired)
		if w.Ready != nil {
			text += fmt.Sprintf(" (ready %d", *w.Ready)
			if w.Updated != nil {
				text += fmt.Sprintf(", up to date %d", *w.Updated)
			}
			text += ")"
		}
		ev := []model.Evidence{{Service: id, Source: "state", At: o.At, Text: text}}
		title := fmt.Sprintf("%s %s has %d of %d replicas available", w.Kind, w.Name, *w.Available, *w.Desired)
		if stuck != nil {
			ev = append(ev, model.Evidence{Service: id, Source: "state", At: o.At, Text: "rollout stuck: ProgressDeadlineExceeded: " + stuck.Message})
			if *w.Available >= *w.Desired {
				title = fmt.Sprintf("%s %s rollout is stuck", w.Kind, w.Name)
			}
		}
		out = append(out, finding(info, sev, id, title, ev,
			[]model.Step{
				{Text: "See why pods are not available: their states and events.", Command: kubectl(w, "get pods -o wide")},
				{Text: "Check the rollout's status and recent revisions; a new revision that cannot start keeps old pods only partly replaced.", Command: kubectl(w, "rollout status "+workloadRef(w)+" --timeout=5s")},
				{Text: "Fix what the pod findings point at; roll back with `kubectl rollout undo` only after checking that the previous revision is compatible with the current data and configuration."},
			},
			[]model.Step{{Text: "Available replicas equal the desired count.", Command: kubectl(w, "get "+workloadRef(w))}},
		))
	}
	return out
}
