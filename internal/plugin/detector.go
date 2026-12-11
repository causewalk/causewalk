package plugin

import (
	"slices"
	"strings"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
	"github.com/causewalk/causewalk/pkg/sdk"
)

// Bounds on a plugin finding; what is over is cut, not rejected.
const (
	maxEvidence = 5
	maxSteps    = 10
	maxTitle    = 120
	maxText     = 500
)

// Detectors returns the plugin.findings detector.
func Detectors() []diagnostics.Detector { return []diagnostics.Detector{Findings{}} }

// Findings turns the plugin.finding observations of external plugins into
// findings. It is pure: it reads observations only, so recorded scenarios
// and snapshots replay plugin findings without running the plugin.
type Findings struct{}

// Info implements diagnostics.Detector.
func (Findings) Info() diagnostics.DetectorInfo {
	return diagnostics.DetectorInfo{
		ID: "plugin.findings", Name: "Findings reported by plugins",
		Description: "External plugins report their diagnosis as plugin.finding observations. Each is checked " +
			"(rule ID in the plugin's namespace, known service, valid severity, confidence and role) and becomes a " +
			"finding with the plugin's rule ID; invalid ones are dropped. Severity and confidence are the plugin's.",
		Severity: model.SeverityWarning, Confidence: model.ConfidenceMedium, Role: model.RoleEither,
		Tags: []string{"plugin"}, Source: "builtin:go/internal/plugin/detector.go",
	}
}

// Detect implements diagnostics.Detector.
func (Findings) Detect(s *diagnostics.Snapshot) []model.Finding {
	known := map[model.ServiceID]bool{}
	for _, svc := range s.Services {
		known[svc.ID] = true
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, o := range s.PluginFindings {
		f, ok := convert(o, known)
		if !ok || seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out
}

func convert(o model.Observation, known map[model.ServiceID]bool) (model.Finding, bool) {
	var in sdk.Finding
	if o.Decode(&in) != nil || !known[o.Service] {
		return model.Finding{}, false
	}
	prefix, rest, ok := strings.Cut(in.RuleID, ".")
	if !ok || prefix != o.Provider || rest == "" || slices.Contains(reserved, prefix) || !kindPattern.MatchString(in.RuleID) {
		return model.Finding{}, false
	}
	sev, err := model.ParseSeverity(in.Severity)
	if err != nil {
		return model.Finding{}, false
	}
	conf := model.Confidence(in.Confidence)
	if conf.Rank() < 0 {
		return model.Finding{}, false
	}
	role := model.Role(in.Role)
	if role != model.RoleCause && role != model.RoleSymptom && role != model.RoleEither {
		return model.Finding{}, false
	}
	title := clip(in.Title, maxTitle)
	if title == "" || len(in.Evidence) == 0 {
		return model.Finding{}, false
	}
	ids := []model.ServiceID{o.Service}
	f := model.Finding{
		ID: model.FindingID(in.RuleID, ids), RuleID: in.RuleID, Title: title,
		Severity: sev, Confidence: conf, Role: role, Services: ids, Origin: "plugin:" + o.Provider,
	}
	for _, e := range in.Evidence[:min(len(in.Evidence), maxEvidence)] {
		src := clip(e.Source, 20)
		if src == "" {
			src = o.Provider
		}
		f.Evidence = append(f.Evidence, model.Evidence{Service: o.Service, Source: src, Text: clip(e.Text, maxText), At: e.At})
	}
	f.Recommendation = steps(in.Recommendation)
	f.Verification = steps(in.Verification)
	return f, true
}

func steps(in []sdk.Step) []model.Step {
	var out []model.Step
	for _, s := range in[:min(len(in), maxSteps)] {
		if t := clip(s.Text, maxText); t != "" {
			out = append(out, model.Step{Text: t, Command: clip(s.Command, maxText)})
		}
	}
	return out
}
