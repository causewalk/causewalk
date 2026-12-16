package docker

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// Detectors returns the Docker provider's Go detectors, for logic that needs the
// dependency graph and therefore cannot be a YAML rule.
func Detectors() []diagnostics.Detector {
	return []diagnostics.Detector{DependencyNotRunning{}, LeftoverContainer{}, ComposeNameConflict{}}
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
			"causewalk.depends-on label) is stopped, was never started or is paused, without " +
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
	{Text: "If it should be running, start it the way it is normally deployed (e.g. docker compose up -d <service>); Causewalk does not start anything."},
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

// When Docker Compose recreates a container it first renames the old one to
// "<12 hex of its ID>_<name>", creates the new one under the name, then removes
// the old one. A container still carrying such a name was left behind by a
// recreate that did not finish.
var recreateName = regexp.MustCompile(`^[0-9a-f]{12}_(.+)$`)

const composeConfigFilesLabel = "com.docker.compose.project.config_files"

// leftover is a renamed copy and the container now holding its name, if any.
type leftover struct {
	old  model.Service
	base model.Service
	has  bool // base exists
}

// leftovers returns the stopped renamed copies in the snapshot, sorted by ID.
func leftovers(s *diagnostics.Snapshot) []leftover {
	byName := map[string]model.Service{}
	for _, svc := range s.Services {
		if svc.Kind == model.KindContainer {
			byName[svc.Target+"\x00"+svc.Name] = svc
		}
	}
	var out []leftover
	for _, svc := range s.Services {
		if svc.Kind != model.KindContainer {
			continue
		}
		m := recreateName.FindStringSubmatch(svc.Name)
		if m == nil {
			continue
		}
		st, ok := s.State[svc.ID]
		if !ok || st.Data.Running || st.Data.Restarting {
			continue // a running copy is mid-recreate, or not a copy at all
		}
		base, has := byName[svc.Target+"\x00"+m[1]]
		out = append(out, leftover{old: svc, base: base, has: has})
	}
	slices.SortFunc(out, func(a, b leftover) int {
		switch {
		case a.old.ID < b.old.ID:
			return -1
		case a.old.ID > b.old.ID:
			return 1
		}
		return 0
	})
	return out
}

// conflicting reports whether the copy and the container holding its name
// belong to different Compose projects: both projects declare that
// container_name, and the last `up` of one took the container from the other.
func (l leftover) conflicting() bool {
	return l.has && l.old.Project != "" && l.base.Project != "" && l.old.Project != l.base.Project
}

func projectText(svc model.Service) string {
	text := fmt.Sprintf("%s belongs to Compose project %q", svc.Name, svc.Project)
	if files := svc.Labels[composeConfigFilesLabel]; files != "" {
		text += " (" + files + ")"
	}
	return text
}

// LeftoverContainer reports a stopped "<id>_<name>" copy left by an interrupted
// Compose recreate. It hides nothing by itself, but tools and people looking
// for <name> find two containers, and the next `up` may stumble over it.
type LeftoverContainer struct{}

// Info implements diagnostics.Detector.
func (LeftoverContainer) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID:   "docker.leftover-container",
		Name: "Leftover container from an interrupted recreate",
		Description: "A stopped container named <12 hex>_<name>: Docker Compose renames the old " +
			"container this way while recreating it and removes it when done, so the recreate " +
			"did not finish. It is easily mistaken for the real container.",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceHigh,
		Role:       model.RoleEither,
		Tags:       []string{"docker", "compose", "deploy"},
		Source:     "builtin:go/internal/providers/docker/detectors.go",
	}
}

var leftoverSteps = []model.Step{
	{Text: "<container> is the old copy Docker Compose keeps while recreating a container; check that nothing still needs it.", Command: "docker inspect --format '{{.State.Status}} {{.Created}} {{index .Config.Labels \"com.docker.compose.project\"}}' <container>"},
	{Text: "If the deploy that left it finished otherwise, remove the copy (run manually; without -v its volumes are kept).", Command: "docker rm <container>"},
}

var leftoverVerify = []model.Step{
	{Text: "docker ps -a lists no container whose name starts with 12 hex digits and an underscore."},
}

// Detect implements diagnostics.Detector.
func (d LeftoverContainer) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, l := range leftovers(s) {
		if l.conflicting() {
			continue // docker.compose-name-conflict explains it
		}
		st := s.State[l.old.ID]
		ev := []model.Evidence{{Service: l.old.ID, Source: "state", At: st.At, Text: "container " + stoppedText(st.Data)}}
		name := recreateName.FindStringSubmatch(l.old.Name)[1]
		if l.has {
			text := fmt.Sprintf("%s exists next to it", l.base.Name)
			if bst, ok := s.State[l.base.ID]; ok && bst.Data.Running {
				text = fmt.Sprintf("%s exists next to it and is running", l.base.Name)
			}
			ev = append(ev, model.Evidence{Service: l.base.ID, Source: "state", At: st.At, Text: text})
		} else {
			ev = append(ev, model.Evidence{Service: l.old.ID, Source: "state", At: st.At, Text: "no container is named " + name + ": the recreate stopped before creating it"})
		}
		out = append(out, model.Finding{
			ID:             model.FindingID(info.ID, []model.ServiceID{l.old.ID}),
			RuleID:         info.ID,
			Title:          info.Name,
			Severity:       info.Severity,
			Confidence:     info.Confidence,
			Role:           info.Role,
			Services:       []model.ServiceID{l.old.ID},
			Evidence:       ev,
			Recommendation: diagnostics.FillSteps(leftoverSteps, l.old),
			Verification:   diagnostics.FillSteps(leftoverVerify, l.old),
		})
	}
	return out
}

// ComposeNameConflict reports a container_name declared by two Compose
// projects: the container is listed under the project that last ran `up`, and
// each deploy of either project recreates it with that project's config.
type ComposeNameConflict struct{}

// Info implements diagnostics.Detector.
func (ComposeNameConflict) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID:   "docker.compose-name-conflict",
		Name: "Two Compose projects claim the same container name",
		Description: "A container and the <12 hex>_<name> copy Compose left while recreating it " +
			"belong to different Compose projects: both projects declare this container_name, " +
			"so a deploy of either one takes the container over with its own configuration.",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceMedium,
		Role:       model.RoleCause,
		Tags:       []string{"docker", "compose", "deploy"},
		Source:     "builtin:go/internal/providers/docker/detectors.go",
	}
}

var nameConflictSteps = []model.Step{
	{Text: "See which project and Compose files each container came from.", Command: "docker inspect --format '{{.Name}} {{index .Config.Labels \"com.docker.compose.project\"}} {{index .Config.Labels \"com.docker.compose.project.config_files\"}}' <container>"},
	{Text: "Keep the service in one Compose project only, or give each project its own container_name, and give every stack a unique project name (name: or -p)."},
	{Text: "Redeploy the project that should own <container> (run manually, e.g. docker compose up -d --remove-orphans); remove the leftover copy only after checking nothing needs it."},
}

var nameConflictVerify = []model.Step{
	{Text: "<container> carries the expected com.docker.compose.project label after deploys of both projects."},
	{Text: "No <12 hex>_<container> copy is left."},
}

// Detect implements diagnostics.Detector.
func (d ComposeNameConflict) Detect(s *diagnostics.Snapshot) []model.Finding {
	info := d.Info()
	var out []model.Finding
	for _, l := range leftovers(s) {
		if !l.conflicting() {
			continue
		}
		at := s.State[l.old.ID].At
		ids := []model.ServiceID{l.base.ID, l.old.ID}
		out = append(out, model.Finding{
			ID:         model.FindingID(info.ID, ids),
			RuleID:     info.ID,
			Title:      info.Name,
			Severity:   info.Severity,
			Confidence: info.Confidence,
			Role:       info.Role,
			Services:   ids,
			Evidence: []model.Evidence{
				{Service: l.base.ID, Source: "labels", At: at, Text: projectText(l.base)},
				{Service: l.old.ID, Source: "labels", At: at, Text: projectText(l.old) + ", left behind while it was recreated"},
			},
			Recommendation: diagnostics.FillSteps(nameConflictSteps, l.base),
			Verification:   diagnostics.FillSteps(nameConflictVerify, l.base),
		})
	}
	return out
}
