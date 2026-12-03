package openapi

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// problems lists what is wrong in a description: the mistakes a hand
// edit makes that a reader or a code generator trips over.
func problems(data []byte) []string {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return []string{"not JSON: " + err.Error()}
	}
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	if doc["openapi"] != "3.1.0" {
		add("openapi is %v, want 3.1.0", doc["openapi"])
	}
	components, _ := doc["components"].(map[string]any)
	refs := map[string]bool{}
	for kind, items := range components {
		m, _ := items.(map[string]any)
		for name := range m {
			refs["#/components/"+kind+"/"+name] = true
		}
	}
	schemes, _ := components["securitySchemes"].(map[string]any)
	tags := map[string]bool{}
	for _, t := range asList(doc["tags"]) {
		if m, ok := t.(map[string]any); ok {
			tags[fmt.Sprint(m["name"])] = true
		}
	}
	// Every $ref anywhere resolves
	var walk func(where string, v any)
	walk = func(where string, v any) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok && !refs[ref] {
				add("%s: $ref %s does not resolve", where, ref)
			}
			if _, ok := x["nullable"]; ok {
				add("%s: nullable is OpenAPI 3.0, use a type list with null", where)
			}
			for k, e := range x {
				walk(where+"."+k, e)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", where, i), e)
			}
		}
	}
	walk("$", doc)
	checkSecurity := func(where string, v any) {
		for _, req := range asList(v) {
			m, _ := req.(map[string]any)
			for name := range m {
				if schemes[name] == nil {
					add("%s: security scheme %s is not defined", where, name)
				}
			}
		}
	}
	checkSecurity("security", doc["security"])
	ids := map[string]string{}
	params := regexp.MustCompile(`\{([^}]+)\}`)
	paths, _ := doc["paths"].(map[string]any)
	for key, v := range paths {
		item, _ := v.(map[string]any)
		var want []string
		for _, m := range params.FindAllStringSubmatch(key, -1) {
			want = append(want, m[1])
		}
		sort.Strings(want)
		for method, o := range item {
			if !methods[method] {
				if method != "servers" && method != "summary" && method != "description" {
					add("%s: %s is not a method", key, method)
				}
				continue
			}
			where := strings.ToUpper(method) + " " + key
			op, _ := o.(map[string]any)
			id, _ := op["operationId"].(string)
			switch {
			case id == "":
				add("%s: no operationId", where)
			case ids[id] != "":
				add("%s: operationId %s is also on %s", where, id, ids[id])
			default:
				ids[id] = where
			}
			if s, _ := op["summary"].(string); strings.TrimSpace(s) == "" || strings.Contains(s, "TODO") {
				add("%s: no summary", where)
			}
			opTags := asList(op["tags"])
			if len(opTags) == 0 {
				add("%s: no tag", where)
			}
			for _, t := range opTags {
				if !tags[fmt.Sprint(t)] {
					add("%s: tag %v is not in the top-level tags", where, t)
				}
			}
			responses, _ := op["responses"].(map[string]any)
			ok := false
			for status := range responses {
				if strings.HasPrefix(status, "1") || strings.HasPrefix(status, "2") || strings.HasPrefix(status, "3") || status == "default" {
					ok = true
				}
			}
			if !ok {
				add("%s: no 1xx, 2xx, 3xx or default answer", where)
			}
			var got []string
			for _, p := range asList(op["parameters"]) {
				if m, _ := p.(map[string]any); m["in"] == "path" {
					got = append(got, fmt.Sprint(m["name"]))
					if m["required"] != true {
						add("%s: path parameter %v is not required", where, m["name"])
					}
				}
			}
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				add("%s: path parameters %v, declared %v", where, want, got)
			}
			if s, ok := op["security"]; ok {
				checkSecurity(where, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// The description in the repository has none of the mistakes, and the
// check finds each of them in a description that has it.
func TestTheDescriptionIsWellFormed(t *testing.T) {
	if p := problems(raw); len(p) > 0 {
		t.Errorf("%d problems in openapi.json:\n  %s", len(p), strings.Join(p, "\n  "))
	}
	ops, err := Operations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) < 800 {
		t.Fatalf("only %d operations", len(ops))
	}

	broken := strings.NewReplacer(
		`"#/components/schemas/ConsoleError"`, `"#/components/schemas/NoSuchSchema"`,
	).Replace(string(raw))
	if p := strings.Join(problems([]byte(broken)), "\n"); !strings.Contains(p, "$ref #/components/schemas/NoSuchSchema does not resolve") {
		t.Errorf("a $ref that does not resolve is not found:\n%s", p)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	paths := doc["paths"].(map[string]any)
	get := paths["/api/openapi.json"].(map[string]any)["get"].(map[string]any)
	get["operationId"] = ""
	get["tags"] = []any{"no-such-tag"}
	get["parameters"] = []any{map[string]any{"name": "id", "in": "path"}}
	data, _ := json.Marshal(doc)
	p := strings.Join(problems(data), "\n")
	for _, want := range []string{
		"GET /api/openapi.json: no operationId",
		"GET /api/openapi.json: tag no-such-tag is not in the top-level tags",
		"GET /api/openapi.json: path parameters [], declared [id]",
		"GET /api/openapi.json: path parameter id is not required",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("not found: %s", want)
		}
	}
}

// Operations reads the servers: console paths as they are, server API
// paths with the /api of their server's URL.
func TestOperationsKnowTheirServer(t *testing.T) {
	ops, err := Operations()
	if err != nil {
		t.Fatal(err)
	}
	find := func(server Server, method, path string) *Operation {
		for i := range ops {
			if ops[i].Server == server && ops[i].Method == method && ops[i].Path == path {
				return &ops[i]
			}
		}
		return nil
	}
	if op := find(Console, "GET", "/api/openapi.json"); op == nil || op.Command != "neodesk api-tokens spec" {
		t.Errorf("the console's GET /api/openapi.json: %+v", op)
	}
	if op := find(ServerAPI, "GET", "/api/peers/{id}"); op == nil || op.Key != "/peers/{id}" || op.Permission != "device.view" {
		t.Errorf("the server API's GET /api/peers/{id}: %+v", op)
	}
	// The server API's /api/health would take the key of the console's
	// /health, so it is keyed whole
	if op := find(ServerAPI, "GET", "/api/health"); op == nil || op.Key != "/api/health" {
		t.Errorf("the server API's GET /api/health: %+v", op)
	}
	if op := find(Console, "GET", "/health"); op == nil || op.Key != "/health" {
		t.Errorf("the console's GET /health: %+v", op)
	}
}

// The served description is compact JSON with the build's version.
func TestTheServedDescriptionNamesTheVersion(t *testing.T) {
	data, err := withVersion(raw, "3.7.1")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Version string `json:"version"`
			Title   string `json:"title"`
		} `json:"info"`
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != "3.7.1" || doc.Info.Title == "" || doc.OpenAPI != "3.1.0" || len(doc.Paths) < 500 {
		t.Errorf("served: openapi %q, info %+v, %d paths", doc.OpenAPI, doc.Info, len(doc.Paths))
	}
	if !strings.HasPrefix(string(data), `{"openapi":"3.1.0","info":{`) || strings.Contains(string(data), "\n") {
		t.Errorf("served JSON starts %.60s", data)
	}
	kept, err := withVersion(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(kept), `"version":"dev"`) {
		t.Error("without a version the description's own is gone")
	}
}

// An operation is the console session's alone when its security asks for
// the session and takes no API token; open and token operations are not.
func TestSessionOnly(t *testing.T) {
	cases := []struct {
		name     string
		security []map[string][]string
		want     bool
	}{
		{"the document's", nil, false},
		{"open to anyone", []map[string][]string{}, false},
		{"an empty requirement", []map[string][]string{{}}, false},
		{"token or session", []map[string][]string{{"apiToken": {}}, {"consoleSession": {}, "csrfToken": {}}}, false},
		{"session and CSRF token", []map[string][]string{{"consoleSession": {}, "csrfToken": {}}}, true},
		{"a client token", []map[string][]string{{"clientToken": {}}}, false},
	}
	for _, c := range cases {
		if got := sessionOnly(c.security); got != c.want {
			t.Errorf("%s: sessionOnly is %v, want %v", c.name, got, c.want)
		}
	}
	ops, err := Operations()
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if op.Method == "PUT" && op.Path == "/api/users/me/profile" && !op.SessionOnly {
			t.Error("PUT /api/users/me/profile is the console session's alone")
		}
	}
}
