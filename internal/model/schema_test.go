package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// The public JSON Schema of the report envelope is generated from the Go types
// and their doc comments, and committed to docs/schema/report.schema.json.
// TestJSONSchema fails when the committed file no longer matches the code, so
// the documented schema cannot drift. Regenerate with `make golden` and review
// the diff: a removed or renamed property is a breaking change (bump
// SchemaVersion and note it in the changelog).
const schemaFile = "../../docs/schema/report.schema.json"

// payloads maps observation kinds to their payload types.
var payloads = map[string]reflect.Type{
	ObsDockerEngine:         reflect.TypeOf(DockerEngine{}),
	ObsContainerState:       reflect.TypeOf(ContainerState{}),
	ObsContainerLogs:        reflect.TypeOf(ContainerLogs{}),
	ObsContainerEvents:      reflect.TypeOf(ContainerEvents{}),
	ObsHostFacts:            reflect.TypeOf(HostFacts{}),
	ObsHostJournal:          reflect.TypeOf(HostJournal{}),
	ObsContainerNetwork:     reflect.TypeOf(ContainerNetwork{}),
	ObsContainerConnections: reflect.TypeOf(ContainerConnections{}),
	ObsContainerConfig:      reflect.TypeOf(ContainerConfig{}),
	ObsPostgresStatus:       reflect.TypeOf(PostgresStatus{}),
	ObsRedisStatus:          reflect.TypeOf(RedisStatus{}),
	ObsEndpointCheck:        reflect.TypeOf(EndpointCheck{}),
}

// enums lists the closed value sets of string types.
var enums = map[reflect.Type][]string{
	reflect.TypeOf(Severity("")):    toStrings(Severities),
	reflect.TypeOf(Confidence("")):  toStrings(Confidences),
	reflect.TypeOf(Role("")):        toStrings(Roles),
	reflect.TypeOf(ServiceKind("")): toStrings(ServiceKinds),
	reflect.TypeOf(TypeSource("")):  toStrings(TypeSources),
	reflect.TypeOf(EdgeSource("")):  toStrings(EdgeSources),
}

func toStrings[T ~string](vs []T) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = string(v)
	}
	return out
}

type schemaGen struct {
	docs map[string]string // "Type" and "Type.Field" → doc comment
	defs map[string]any
}

func TestJSONSchema(t *testing.T) {
	got, err := generateSchema()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(schemaFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(schemaFile, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatalf("%v (run `make golden`)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is out of date with the Go types; run `make golden` and review the diff", schemaFile)
	}
}

// TestGoldenReportMatchesSchema checks the reference report against the
// generated schema's required properties, enums and observation payloads, as a
// smoke test of the schema itself (no third-party validator).
func TestGoldenReportMatchesSchema(t *testing.T) {
	t.Parallel()
	raw, err := generateSchema()
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile(goldenReport)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(report, &doc); err != nil {
		t.Fatal(err)
	}
	defs := schema["$defs"].(map[string]any)
	if errs := check(doc, schema, defs, "$"); len(errs) > 0 {
		t.Errorf("golden report does not match the schema:\n  %s", strings.Join(errs, "\n  "))
	}
}

// check is a minimal validator for the subset of JSON Schema the generator emits.
func check(v any, s map[string]any, defs map[string]any, path string) []string {
	if ref, ok := s["$ref"].(string); ok {
		return check(v, defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any), defs, path)
	}
	var errs []string
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			found = found || e == v
		}
		if !found {
			errs = append(errs, fmt.Sprintf("%s: %v not in %v", path, v, enum))
		}
	}
	if c, ok := s["const"]; ok && c != v {
		errs = append(errs, fmt.Sprintf("%s: %v ≠ const %v", path, v, c))
	}
	switch typ := s["type"]; typ {
	case "object":
		obj, ok := v.(map[string]any)
		if !ok {
			return append(errs, fmt.Sprintf("%s: want object", path))
		}
		for _, r := range asList(s["required"]) {
			if _, ok := obj[r]; !ok {
				errs = append(errs, fmt.Sprintf("%s: missing required %q", path, r))
			}
		}
		props, _ := s["properties"].(map[string]any)
		for k, val := range obj {
			if ps, ok := props[k].(map[string]any); ok {
				errs = append(errs, check(val, ps, defs, path+"."+k)...)
			} else if ap, ok := s["additionalProperties"].(map[string]any); ok {
				errs = append(errs, check(val, ap, defs, path+"."+k)...)
			} else if props != nil {
				errs = append(errs, fmt.Sprintf("%s: unknown property %q", path, k))
			}
		}
		for _, cond := range asAny(s["allOf"]) {
			c := cond.(map[string]any)
			kind := c["if"].(map[string]any)["properties"].(map[string]any)["kind"].(map[string]any)["const"]
			if obj["kind"] == kind {
				data := c["then"].(map[string]any)["properties"].(map[string]any)["data"].(map[string]any)
				errs = append(errs, check(obj["data"], data, defs, path+".data")...)
			}
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return append(errs, fmt.Sprintf("%s: want array", path))
		}
		for i, item := range arr {
			errs = append(errs, check(item, s["items"].(map[string]any), defs, fmt.Sprintf("%s[%d]", path, i))...)
		}
	case "string":
		if _, ok := v.(string); !ok {
			errs = append(errs, fmt.Sprintf("%s: want string", path))
		}
	case "integer", "number":
		if _, ok := v.(float64); !ok {
			errs = append(errs, fmt.Sprintf("%s: want number", path))
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			errs = append(errs, fmt.Sprintf("%s: want boolean", path))
		}
	}
	return errs
}

func asAny(v any) []any { l, _ := v.([]any); return l }

func asList(v any) []string {
	var out []string
	for _, x := range asAny(v) {
		out = append(out, x.(string))
	}
	return out
}

func generateSchema() ([]byte, error) {
	docs, err := readDocs(".")
	if err != nil {
		return nil, err
	}
	g := &schemaGen{docs: docs, defs: map[string]any{}}
	root := g.object(reflect.TypeOf(Report{}))
	props := root["properties"].(map[string]any)
	props["schema_version"] = map[string]any{
		"const":       SchemaVersion,
		"description": fmt.Sprintf("Version of this schema. Consumers should reject versions they do not know. This document describes version %d.", SchemaVersion),
	}

	kinds := make([]string, 0, len(payloads))
	for k := range payloads {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var allOf []any
	for _, k := range kinds {
		allOf = append(allOf, map[string]any{
			"if":   map[string]any{"properties": map[string]any{"kind": map[string]any{"const": k}}, "required": []string{"kind"}},
			"then": map[string]any{"properties": map[string]any{"data": g.ref(payloads[k])}},
		})
	}
	obs := g.defs["Observation"].(map[string]any)
	obs["allOf"] = allOf
	obs["properties"].(map[string]any)["kind"].(map[string]any)["description"] =
		"Payload type of data. Known kinds: " + strings.Join(kinds, ", ") + ". Ignore observations of unknown kinds."

	g.defs["ServiceID"] = map[string]any{
		"type":        "string",
		"pattern":     "^[^/]+/(" + strings.Join(toStrings(ServiceKinds), "|") + ")/.+$",
		"description": g.docs["ServiceID"],
	}
	schema := map[string]any{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"$id":         fmt.Sprintf("urn:causewalk:report:v%d", SchemaVersion),
		"title":       "Causewalk report",
		"description": "Envelope of every machine-readable Causewalk output (scan, diagnose, snapshots, MCP). Generated from internal/model; see docs/output.md.",
		"$defs":       g.defs,
	}
	for k, v := range root {
		schema[k] = v
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(schema); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var (
	timeType = reflect.TypeOf(time.Time{})
	rawType  = reflect.TypeOf(json.RawMessage{})
	sidType  = reflect.TypeOf(ServiceID(""))
)

// ref returns a $ref to t's definition, creating it on first use.
func (g *schemaGen) ref(t reflect.Type) map[string]any {
	name := t.Name()
	if _, ok := g.defs[name]; !ok {
		g.defs[name] = map[string]any{} // placeholder breaks recursion
		g.defs[name] = g.object(t)
	}
	return map[string]any{"$ref": "#/$defs/" + name}
}

func (g *schemaGen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	var required []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" || !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		s := g.typeSchema(f.Type)
		if d := g.docs[t.Name()+"."+f.Name]; d != "" {
			if _, isRef := s["$ref"]; isRef {
				s = map[string]any{"allOf": []any{s}, "description": d}
			} else {
				s["description"] = d
			}
		}
		props[name] = s
		if !strings.Contains(opts, "omitempty") {
			required = append(required, name)
		}
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	if d := g.docs[t.Name()]; d != "" {
		out["description"] = d
	}
	return out
}

func (g *schemaGen) typeSchema(t reflect.Type) map[string]any {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t {
	case timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	case rawType:
		return map[string]any{"description": "Payload; its type depends on kind."}
	case sidType:
		return map[string]any{"$ref": "#/$defs/ServiceID"}
	}
	if values, ok := enums[t]; ok {
		if _, done := g.defs[t.Name()]; !done {
			g.defs[t.Name()] = map[string]any{"type": "string", "enum": values, "description": g.docs[t.Name()]}
		}
		return map[string]any{"$ref": "#/$defs/" + t.Name()}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int64, reflect.Int32:
		return map[string]any{"type": "integer"}
	case reflect.Uint16:
		return map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}
	case reflect.Uint64:
		return map[string]any{"type": "integer", "minimum": 0}
	case reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice:
		return map[string]any{"type": "array", "items": g.typeSchema(t.Elem())}
	case reflect.Map:
		if t.Elem().Kind() == reflect.Interface {
			return map[string]any{"type": "object"}
		}
		return map[string]any{"type": "object", "additionalProperties": g.typeSchema(t.Elem())}
	case reflect.Struct:
		return g.ref(t)
	}
	panic(fmt.Sprintf("schema: unsupported type %s", t))
}

// readDocs collects doc and line comments of types and struct fields.
func readDocs(dir string) (map[string]string, error) {
	fset := token.NewFileSet()
	docs := map[string]string{}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts := spec.(*ast.TypeSpec)
				doc := ts.Doc
				if doc == nil && len(gd.Specs) == 1 {
					doc = gd.Doc
				}
				docs[ts.Name.Name] = clean(doc)
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fld := range st.Fields.List {
					text := clean(fld.Doc)
					if text == "" {
						text = clean(fld.Comment)
					}
					for _, n := range fld.Names {
						docs[ts.Name.Name+"."+n.Name] = text
					}
				}
			}
		}
	}
	return docs, nil
}

func clean(cg *ast.CommentGroup) string {
	if cg == nil {
		return ""
	}
	return strings.Join(strings.Fields(cg.Text()), " ")
}
