package contract

// The answers of the goldens against openapi.json: every member of a
// recorded 2xx answer of an operation openapi.json describes is a property
// of that operation's response schema, at every depth. A member the schema
// doesn't name is a field the description lost track of (a rename it
// missed, a field it never had), which the unit guard can't see when its
// name is generic (size). Operations openapi.json describes only in part
// are in schemaIncomplete.

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// schemaIncomplete are operations whose response schema named only part
// of the answer before this check existed, by "METHOD /path" of
// openapi.json, with the reason.
var schemaIncomplete = map[string]string{
	"DELETE /api/panel/api-tokens/{id}":               "described incompletely before #712",
	"GET /api/cdap-studio/templates":                  "described incompletely before #712",
	"GET /api/cdap/devices/{id}":                      "described incompletely before #712",
	"GET /api/cdap/devices/{id}/state":                "described incompletely before #712",
	"GET /api/companion-releases/auto-import":         "described incompletely before #712",
	"GET /api/device-fields/{id}":                     "described incompletely before #712",
	"GET /api/devices/{id}":                           "described incompletely before #712",
	"GET /api/devices/{id}/groups":                    "described incompletely before #712",
	"GET /api/openapi.json":                           "described incompletely before #712",
	"GET /api/panel/api-tokens":                       "described incompletely before #712",
	"GET /api/panel/api-tokens/current":               "described incompletely before #712",
	"GET /api/panel/languages":                        "described incompletely before #712",
	"GET /api/panel/languages/{code}/missing":         "described incompletely before #712",
	"GET /api/settings/branding":                      "described incompletely before #712",
	"GET /api/settings/branding/export":               "described incompletely before #712",
	"GET /api/tickets":                                "described incompletely before #712",
	"GET /api/tickets/{id}":                           "described incompletely before #712",
	"GET /api/tickets/{id}/comments":                  "described incompletely before #712",
	"POST /api/device-groups":                         "described incompletely before #712",
	"POST /api/settings/branding":                     "described incompletely before #712",
	"POST /api/settings/branding/profiles/{id}/apply": "described incompletely before #712",
	"POST /api/settings/branding/reset":               "described incompletely before #712",
	"POST /api/toolkit/wol":                           "described incompletely before #712",
	"PUT /api/companion-releases/auto-import":         "described incompletely before #712",
	"PUT /api/users/{id}/profile":                     "described incompletely before #712",
}

type openAPI struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

// operation is a path of openapi.json as a pattern, with its responses.
type operation struct {
	method, path string
	pattern      *regexp.Regexp
	responses    map[string]json.RawMessage
}

func loadOperations(t *testing.T, raw []byte) (*openAPI, []operation) {
	t.Helper()
	var spec openAPI
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\\\{[^/]+?\\\}`)
	var ops []operation
	for path, item := range spec.Paths {
		if !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/ws/") {
			// the server API's paths: no golden records them
			continue
		}
		pattern := regexp.MustCompile("^" + param.ReplaceAllString(regexp.QuoteMeta(path), `[^/]+`) + "$")
		for method, rawOp := range item {
			var op struct {
				Responses map[string]json.RawMessage `json:"responses"`
			}
			if json.Unmarshal(rawOp, &op) != nil || op.Responses == nil {
				continue
			}
			ops = append(ops, operation{method: strings.ToUpper(method), path: path, pattern: pattern, responses: op.Responses})
		}
	}
	// a path without parameters before one with them
	sort.Slice(ops, func(i, j int) bool {
		return strings.Count(ops[i].path, "{") < strings.Count(ops[j].path, "{")
	})
	return &spec, ops
}

// schemaOf is the JSON schema of an answer of status, nil when openapi.json
// gives none.
func (op operation) schemaOf(spec *openAPI, status int) map[string]any {
	for _, key := range []string{strconv.Itoa(status), fmt.Sprintf("%dXX", status/100), "default"} {
		raw, ok := op.responses[key]
		if !ok {
			continue
		}
		var resp map[string]any
		if json.Unmarshal(raw, &resp) != nil {
			return nil
		}
		resp = resolve(spec, resp)
		content, _ := resp["content"].(map[string]any)
		for media, v := range content {
			if !strings.Contains(media, "json") {
				continue
			}
			m, _ := v.(map[string]any)
			s, _ := m["schema"].(map[string]any)
			return s
		}
		return nil
	}
	return nil
}

func resolve(spec *openAPI, s map[string]any) map[string]any {
	for i := 0; i < 20; i++ {
		ref, ok := s["$ref"].(string)
		if !ok {
			return s
		}
		var next map[string]any
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		if raw, ok := spec.Components.Schemas[name]; ok && json.Unmarshal(raw, &next) == nil {
			s = next
			continue
		}
		var responses map[string]map[string]json.RawMessage
		_ = responses
		return map[string]any{}
	}
	return s
}

// shapes are the schemas a value may follow: the schema itself and every
// alternative of its allOf, oneOf and anyOf, resolved.
func shapes(spec *openAPI, s map[string]any) []map[string]any {
	if s == nil {
		return nil
	}
	s = resolve(spec, s)
	out := []map[string]any{s}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		list, _ := s[key].([]any)
		for _, e := range list {
			if m, ok := e.(map[string]any); ok {
				out = append(out, shapes(spec, m)...)
			}
		}
	}
	return out
}

// memberProblems lists the members of value that schema doesn't name, by
// their path.
func memberProblems(spec *openAPI, schema map[string]any, value any, where string) []string {
	all := shapes(spec, schema)
	if len(all) == 0 {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		props := map[string]map[string]any{}
		open := false
		var extra []map[string]any
		named := false
		for _, s := range all {
			if p, ok := s["properties"].(map[string]any); ok {
				named = true
				for name, ps := range p {
					if m, ok := ps.(map[string]any); ok {
						props[name] = m
					}
				}
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				open = open || ap
			case map[string]any:
				open = true
				extra = append(extra, ap)
			}
			if _, ok := s["patternProperties"]; ok {
				open = true
			}
		}
		if !named {
			// an object the schema doesn't describe member by member
			return nil
		}
		var problems []string
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			path := where + "." + name
			if ps, ok := props[name]; ok {
				problems = append(problems, memberProblems(spec, ps, v[name], path)...)
				continue
			}
			if open {
				for _, e := range extra {
					problems = append(problems, memberProblems(spec, e, v[name], path)...)
				}
				continue
			}
			problems = append(problems, path)
		}
		return problems
	case []any:
		var problems []string
		for _, s := range all {
			items, ok := s["items"].(map[string]any)
			if !ok {
				continue
			}
			for i, e := range v {
				problems = append(problems, memberProblems(spec, items, e, fmt.Sprintf("%s[%d]", where, i))...)
			}
			break
		}
		return problems
	}
	return nil
}

// schemaProblems checks every 2xx JSON answer of the goldens in dir against
// the operations of the spec.
func schemaProblems(t *testing.T, dir string, rawSpec []byte) []string {
	t.Helper()
	spec, ops := loadOperations(t, rawSpec)
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var g struct {
			Request struct {
				Method, Path string
			} `json:"request"`
			Answers []struct {
				Status int `json:"status"`
				Body   struct {
					Kind string `json:"kind"`
					JSON any    `json:"json"`
				} `json:"body"`
			} `json:"answers"`
		}
		if json.Unmarshal(raw, &g) != nil {
			return nil
		}
		method := strings.ToUpper(g.Request.Method)
		if method == "" {
			method = "GET"
		}
		urlPath, _, _ := strings.Cut(g.Request.Path, "?")
		var op *operation
		for i := range ops {
			if ops[i].method == method && ops[i].pattern.MatchString(urlPath) {
				op = &ops[i]
				break
			}
		}
		if op == nil {
			return nil
		}
		key := op.method + " " + op.path
		if _, skip := schemaIncomplete[key]; skip {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		seen := map[string]bool{}
		for _, a := range g.Answers {
			if a.Status < 200 || a.Status > 299 || a.Body.Kind != "json" {
				continue
			}
			for _, p := range memberProblems(spec, op.schemaOf(spec, a.Status), a.Body.JSON, "") {
				line := fmt.Sprintf("%s (%s): %s is not in the schema of %d", rel, key, strings.TrimPrefix(p, "."), a.Status)
				if !seen[line] {
					seen[line] = true
					problems = append(problems, line)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(problems)
	return problems
}

func TestGoldenAnswersFollowTheirSchema(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "openapi", "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	problems := schemaProblems(t, filepath.Join("testdata", "golden"), raw)
	if len(problems) > 0 {
		t.Errorf("%d answers have members openapi.json doesn't describe:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
}

// TestSchemaCheckFindsAnUndescribedMember: an answer with a member the
// schema doesn't name fails, one that follows it passes, and a schema
// with additionalProperties takes any member.
func TestSchemaCheckFindsAnUndescribedMember(t *testing.T) {
	spec := []byte(`{"paths":{"/api/x/{id}":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{
		"type":"object","properties":{"size_bytes":{"type":"integer"},"rows":{"type":"array","items":{"$ref":"#/components/schemas/Row"}},
		"extra":{"type":"object","additionalProperties":true}}}}}}}}}},
		"components":{"schemas":{"Row":{"type":"object","properties":{"name":{"type":"string"}}}}}}`)
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`{"request":{"method":"GET","path":"/api/x/7"},"answers":[{"status":200,"body":{"kind":"json","json":`+body+`}}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("good.json", `{"size_bytes":1,"rows":[{"name":"a"}],"extra":{"anything":1}}`)
	if got := schemaProblems(t, dir, spec); len(got) != 0 {
		t.Fatalf("a good answer: %v", got)
	}
	write("bad.json", `{"size":"1 MB","rows":[{"name":"a","count":2}]}`)
	got := schemaProblems(t, dir, spec)
	if len(got) != 2 || !strings.Contains(got[0], "rows[0].count") || !strings.Contains(got[1], ": size is not") {
		t.Errorf("problems %v, want rows[0].count and size", got)
	}
}
