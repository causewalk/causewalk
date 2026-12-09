package docker

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/stackdoctor/stackdoctor/internal/diagnostics"
	"github.com/stackdoctor/stackdoctor/internal/model"
)

// Detectors returns the Docker provider's Go detectors, for logic that needs the
// dependency graph and therefore cannot be a YAML rule.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{DependencyNotRunning{}}
}

// DependencyNotRunning reports a service that others depend on (declared edge,
// confidence ≥ medium) and that is not running although nothing failed: it was
// stopped, never started, or is paused. Crashes are left to docker.exit-nonzero,
// docker.restart-loop, docker.oom-killed and docker.port-conflict, so a stopped
// dependency gets exactly one root-cause finding.
type DependencyNotRunning struct{}

// Info implements diagnostics.Detector.
func (DependencyNotRunning) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID:   "docker.dependency-not-running",
		Name: "Dependency is not running",
		Description: "A service that running services depend on (Compose depends_on or the " +
			"stackdoctor.depends-on label) is stopped, was never started or is paused, without " +
			"having crashed. Its dependents will fail to connect to it.",
		Severity:   model.SeverityError,
		Confidence: model.ConfidenceHigh,
		Role:       model.RoleCause,
		Tags:       []string{"docker", "dependency", "availability"},
		Source:     "builtin:go/internal/providers/docker/detectors.go",
	}
}

var dependencyNotRunningSteps = []model.Step{
	{Text: "Find out why <container> is not running: stopped by someone, never started after a deploy, or paused."},
	{Text: "Check its last state and when it stopped.", Command: "docker inspect --format '{{.State.Status}} {{.State.ExitCode}} {{.State.FinishedAt}}' <container>"},
	{Text: "If it should be running, start it the way it is normally deployed (e.g. docker compose up -d <service>); StackDoctor does not start anything."},
}

var dependencyNotRunningVerify = []model.Step{
	{Text: "<container> is running (and healthy, if it has a health check)."},
	{Text: "Its dependents stop logging connection errors."},
}

// normalStopCodes are exit codes of a deliberate stop (SIGINT, SIGKILL after the
// stop timeout, SIGTERM) rather than a crash.
var normalStopCodes = []int{0, 130, 137, 143}

// Detect implements diagnostics.Detector.
func (d DependencyNotRunning) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	svcs := map[model.ServiceID]model.Service{}
	for _, svc := range s.Services {
		svcs[svc.ID] = svc
	}
	dependents := map[model.ServiceID][]model.Edge{}
	for _, e := range s.Edges {
		if e.Confidence.Rank() < model.ConfidenceMedium.Rank() {
			continue
		}
		from, ok := s.State[e.From]
		if !ok || (!from.Data.Running && !from.Data.Restarting) {
			continue // nobody running needs it right now
		}
		to, ok := s.State[e.To]
		if !ok || !stoppedCleanly(to.Data) {
			continue
		}
		dependents[e.To] = append(dependents[e.To], e)
	}

	ids := make([]model.ServiceID, 0, len(dependents))
	for id := range dependents {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]model.Finding, 0, len(ids))
	for _, id := range ids {
		st := s.State[id]
		edges := dependents[id]
		sort.Slice(edges, func(i, j int) bool { return edges[i].From < edges[j].From })
		ev := []model.Evidence{{Service: id, Source: "state", At: st.At, Text: "container " + stoppedText(st.Data)}}
		for _, e := range edges {
			text := fmt.Sprintf("%s is running and depends on it (%s", svcs[e.From].Name, e.Source)
			if e.Evidence != "" {
				text += ": " + e.Evidence
			}
			ev = append(ev, model.Evidence{Service: e.From, Source: "graph", At: st.At, Text: text + ")"})
		}
		out = append(out, model.Finding{
			ID:             model.FindingID(info.ID, []model.ServiceID{id}),
			RuleID:         info.ID,
			Title:          info.Name,
			Severity:       info.Severity,
			Confidence:     info.Confidence,
			Role:           info.Role,
			Services:       []model.ServiceID{id},
			Evidence:       ev,
			Recommendation: diagnostics.FillSteps(dependencyNotRunningSteps, svcs[id]),
			Verification:   diagnostics.FillSteps(dependencyNotRunningVerify, svcs[id]),
		})
	}
	return out
}

func stoppedCleanly(st model.ContainerState) bool {
	if st.Status == "paused" {
		return true // Docker reports a paused container as Running=true
	}
	if st.Running || st.Restarting || st.OOMKilled || st.Error != "" {
		return false
	}
	switch st.Status {
	case "created":
		return true
	case "exited":
		return slices.Contains(normalStopCodes, st.ExitCode)
	default:
		return false
	}
}

func stoppedText(st model.ContainerState) string {
	var b strings.Builder
	switch st.Status {
	case "created":
		b.WriteString("was created but never started")
	case "paused":
		b.WriteString("is paused")
	default:
		fmt.Fprintf(&b, "is %s (exit code %d", st.Status, st.ExitCode)
		if st.FinishedAt != nil && !st.FinishedAt.IsZero() {
			fmt.Fprintf(&b, ", stopped at %s", st.FinishedAt.UTC().Format(time.RFC3339))
		}
		b.WriteString(")")
	}
	return b.String()
}
