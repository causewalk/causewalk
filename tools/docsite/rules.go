package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/causewalk/causewalk/internal/diagnostics"
	"github.com/causewalk/causewalk/internal/model"
)

// entry is one rule or Go detector in the catalogue.
type entry struct {
	ID, Name, Description string
	Severity              model.Severity
	Confidence            model.Confidence
	Role                  model.Role
	ServiceType, Tags     []string
	Source                string // "builtin:redis/aof-corruption.yaml" or "builtin:go/<path>"
	// YAML rules only.
	Raw          []byte
	Steps        []model.Step
	Verification []model.Step
	References   []string
}

func (e entry) detector() bool { return strings.HasPrefix(e.Source, "builtin:go/") }

// group is the provider part of the ID ("redis" in "redis.aof-corruption").
func (e entry) group() string { g, _, _ := strings.Cut(e.ID, "."); return g }

func (e entry) slug() string { _, s, _ := strings.Cut(e.ID, "."); return s }

// sourceFile is the repository path the rule or detector is defined in.
func (e entry) sourceFile() string {
	if p, ok := strings.CutPrefix(e.Source, "builtin:go/"); ok {
		return p
	}
	return "rules/builtin/" + strings.TrimPrefix(e.Source, "builtin:")
}

func catalogue(e *diagnostics.Engine) []entry {
	var list []entry
	for _, r := range e.Rules() {
		list = append(list, entry{
			ID: r.ID, Name: r.Name, Description: r.Description, Severity: r.Severity, Confidence: r.Confidence,
			Role: r.Role, ServiceType: r.Match.ServiceType, Tags: r.Tags, Source: r.Source,
			Raw: r.Raw, Steps: r.Recommendation, Verification: r.Verification, References: r.References,
		})
	}
	for _, d := range e.Detectors() {
		i := d.Info()
		list = append(list, entry{
			ID: i.ID, Name: i.Name, Description: i.Description, Severity: i.Severity, Confidence: i.Confidence,
			Role: i.Role, ServiceType: i.ServiceType, Tags: i.Tags, Source: i.Source,
		})
	}
	sort.Slice(list, func(a, b int) bool { return list[a].ID < list[b].ID })
	return list
}

// groupTitles names the catalogue's sections; an unknown group is shown by its ID prefix.
var groupTitles = map[string]string{
	"app": "Applications", "docker": "Docker", "endpoint": "Declared services", "kubernetes": "Kubernetes",
	"linux": "Linux hosts", "nginx": "Nginx", "plugin": "Plugins", "postgres": "PostgreSQL",
	"redis": "Redis", "spring": "Spring Boot",
}

func groupTitle(g string) string {
	if t, ok := groupTitles[g]; ok {
		return t
	}
	return g
}

var roleText = map[model.Role]string{
	model.RoleCause:   "a root cause: never explained by another service's problem",
	model.RoleSymptom: "a symptom: explained by a cause on the same service or a dependency when there is one",
	model.RoleEither:  "a cause or a symptom, depending on what else is found",
}

func rulePages(repo string, list []entry, files map[string][]byte) error {
	groups := map[string][]entry{}
	for _, e := range list {
		groups[e.group()] = append(groups[e.group()], e)
	}
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Slice(names, func(i, j int) bool { return groupTitle(names[i]) < groupTitle(names[j]) })

	var idx strings.Builder
	fmt.Fprintf(&idx, "Every diagnostic Causewalk runs: %d built-in YAML rules and Go detectors. `causewalk rules list` shows the same list, with rules from trusted [rule repositories](../docs/extending/rule-repos/) added, and `causewalk rules show ID` prints one.\n\n", len(list))
	idx.WriteString("- **Severity** is the highest a finding of the rule can have; some detectors raise less for milder measurements.\n")
	idx.WriteString("- **Role** guides correlation: a *cause* is a root-cause candidate, a *symptom* is explained by a cause when one is visible, *either* can be both.\n")
	idx.WriteString("- Findings are candidates with evidence and confidence, never certainties. Suggested steps are text: nothing is run for you.\n\n")
	for w, g := range names {
		fmt.Fprintf(&idx, "## %s\n\n| Rule | Severity | Role | Service types | Kind |\n|---|---|---|---|---|\n", groupTitle(g))
		for _, e := range groups[g] {
			fmt.Fprintf(&idx, "| [%s](%s/%s/) `%s` | %s | %s | %s | %s |\n",
				text(e.Name), g, e.slug(), e.ID, e.Severity, e.Role, types(e.ServiceType), kind(e))
		}
		idx.WriteString("\n")
		files["rules/"+g+"/_index.md"] = frontMatter(map[string]any{"title": groupTitle(g), "weight": w + 1},
			fmt.Sprintf("Rules and detectors for %s. See the [rule catalogue](../) for all of them.\n", groupTitle(g)))
		for i, e := range groups[g] {
			page, err := rulePage(repo, e, i+1)
			if err != nil {
				return fmt.Errorf("rule %s: %w", e.ID, err)
			}
			files["rules/"+g+"/"+e.slug()+".md"] = page
		}
	}
	files["rules/_index.md"] = frontMatter(map[string]any{"title": "Rule catalogue", "linkTitle": "Rules", "weight": 2}, idx.String())
	return nil
}

func rulePage(repo string, e entry, weight int) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "`%s` · %s\n\n", e.ID, kind(e))
	b.WriteString("| Severity | Confidence | Role | Service types | Tags |\n|---|---|---|---|---|\n")
	fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n\n", e.Severity, e.Confidence, e.Role, types(e.ServiceType), strings.Join(e.Tags, ", "))
	fmt.Fprintf(&b, "%s\n\n", text(strings.TrimSpace(e.Description)))
	if t, ok := roleText[e.Role]; ok {
		fmt.Fprintf(&b, "Correlation treats it as %s.\n\n", t)
	}
	if e.detector() {
		b.WriteString("## How it works\n\n")
		fmt.Fprintf(&b, "This is a Go detector: its checks need more than the YAML rule format offers (thresholds, the dependency graph, several observations at once). The logic is in [`%s`](%s). Its suggested steps depend on what it measured and are printed with each finding.\n\n",
			e.sourceFile(), repoURL+"/blob/main/"+e.sourceFile())
	} else {
		writeSteps(&b, "Suggested steps", "Run manually, in this order.", e.Steps, true)
		writeSteps(&b, "Verification", "", e.Verification, false)
		if len(e.References) > 0 {
			b.WriteString("## References\n\n")
			for _, r := range e.References {
				fmt.Fprintf(&b, "- <%s>\n", r)
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "## Rule\n\n[`%s`](%s)\n\n```yaml\n%s\n```\n\n", e.sourceFile(), repoURL+"/blob/main/"+e.sourceFile(), strings.TrimSpace(string(e.Raw)))
	}
	sc, err := scenarios(repo, e.ID)
	if err != nil {
		return nil, err
	}
	if len(sc) > 0 {
		b.WriteString("## Test scenarios\n\nRecorded observations the rule is tested against: it must raise the finding in the positive cases and stay silent in the negative ones.\n\n")
		for _, s := range sc {
			fmt.Fprintf(&b, "- [`%s`](%s) (%s): %s\n", s.name, repoURL+"/tree/main/"+s.dir, s.outcome(), text(s.Description))
		}
		b.WriteString("\n")
	}
	return frontMatter(map[string]any{"title": e.Name, "weight": weight}, b.String()), nil
}

func writeSteps(b *strings.Builder, title, intro string, steps []model.Step, numbered bool) {
	if len(steps) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s\n\n", title)
	if intro != "" {
		fmt.Fprintf(b, "%s\n\n", intro)
	}
	for i, s := range steps {
		marker := "-"
		if numbered {
			marker = fmt.Sprintf("%d.", i+1)
		}
		fmt.Fprintf(b, "%s %s\n", marker, text(s.Text))
		if s.Command != "" {
			pad := strings.Repeat(" ", len(marker)+1)
			fmt.Fprintf(b, "\n%s```text\n%s%s\n%s```\n\n", pad, pad, s.Command, pad)
		}
	}
	b.WriteString("\n")
}

type scenario struct {
	name, dir   string
	Description string `yaml:"description"`
	Expect      []any  `yaml:"expect"`
}

func (s scenario) outcome() string {
	if len(s.Expect) == 0 {
		return "no finding"
	}
	if len(s.Expect) == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", len(s.Expect))
}

func scenarios(repo, id string) ([]scenario, error) {
	dir := path.Join("testdata/scenarios", id)
	entries, err := os.ReadDir(filepath.Join(repo, filepath.FromSlash(dir)))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []scenario
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		d := path.Join(dir, e.Name())
		data, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(d), "scenario.yaml")) //nolint:gosec // scenario directories of the repository
		if err != nil {
			return nil, err
		}
		s := scenario{name: e.Name(), dir: d}
		if err := yaml.Unmarshal(data, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", d, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func kind(e entry) string {
	if e.detector() {
		return "Go detector"
	}
	return "YAML rule"
}

func types(t []string) string {
	if len(t) == 0 {
		return "any"
	}
	return strings.Join(t, ", ")
}

// text escapes rule text for Markdown: angle brackets (placeholders such as
// <container>) would otherwise be dropped as raw HTML, and a pipe would break
// a table cell.
func text(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "|", `\|`, "\n", " ").Replace(s)
}
