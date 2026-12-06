package integrations

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/openapi"
)

// webhookCases are payloads the producers build, by event type: each
// webhook openapi.json publishes needs at least one, made through the
// producer's own function, so the published schema is held against what
// goes out.
func webhookCases(t *testing.T, s *Service) map[Type][]Event {
	t.Helper()
	ctx := context.Background()
	start := time.Unix(1_800_000_000, 0).UTC()
	end := start.Add(21 * time.Minute)
	relayed := sessionRow{id: 41, host: "111111111", peer: "222222222", peerName: "OPS-PC", peerIP: "198.51.100.7", user: "olga",
		transport: "request_relay", relayUUID: "u-1", relayVia: "nodes:fra-1,ams-2", connKind: "remote", unattended: "no",
		endReason: "closed", started: start, ended: &end}
	web := sessionRow{id: 42, host: "111111111", peer: webRemotePeer, peerName: "Web Remote", user: webRemoteUser,
		transport: "punch_hole", connKind: "file", started: start, ended: &end, endReason: "host_offline"}
	return map[Type][]Event{
		SessionStarted: {s.sessionStartEvent(ctx, relayed), s.sessionStartEvent(ctx, web)},
		SessionEnded:   {s.sessionEndEvent(ctx, relayed), s.sessionEndEvent(ctx, web)},
	}
}

// TestWebhookSchemasHoldWhatTheProducersBuild: for every webhook of
// openapi.json, the payloads its producer builds have only members the
// schema names, every member it requires, and values of its types, value
// lists and patterns.
func TestWebhookSchemasHoldWhatTheProducersBuild(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		s := newService(t, sdb, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		cases := webhookCases(t, s)
		var spec struct {
			Webhooks   map[string]json.RawMessage `json:"webhooks"`
			Components struct {
				Schemas map[string]map[string]any `json:"schemas"`
			} `json:"components"`
		}
		if err := json.Unmarshal(openapi.Raw(), &spec); err != nil {
			t.Fatal(err)
		}
		if len(spec.Webhooks) == 0 {
			t.Fatal("openapi.json publishes no webhooks")
		}
		var names []string
		for name := range spec.Webhooks {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			schema := spec.Components.Schemas["Webhook"+schemaName(name)+"Data"]
			if schema == nil {
				t.Errorf("%s: no schema Webhook%sData", name, schemaName(name))
				continue
			}
			evs := cases[Type(name)]
			if len(evs) == 0 {
				t.Errorf("%s: openapi.json publishes it and no producer case builds it", name)
				continue
			}
			for i, ev := range evs {
				if ev.Type != Type(name) {
					t.Errorf("%s case %d is a %s", name, i, ev.Type)
				}
				raw, _ := json.Marshal(ev.Data)
				var data any
				_ = json.Unmarshal(raw, &data)
				for _, p := range schemaProblems(schema, data, name) {
					t.Errorf("case %d: %s", i, p)
				}
			}
		}
	})
}

// TestTheWebhookSchemaCheckFindsProblems: a member the schema doesn't
// name, a missing required one, a wrong type, a value off the list and
// one off the pattern are each found.
func TestTheWebhookSchemaCheckFindsProblems(t *testing.T) {
	schema := map[string]any{"type": "object", "required": []any{"a"}, "properties": map[string]any{
		"a": map[string]any{"type": "string", "enum": []any{"x", "y"}},
		"n": map[string]any{"type": "integer"},
		"p": map[string]any{"type": "string", "pattern": "^node:[a-z]+$"},
	}}
	for _, c := range []struct {
		data string
		want string
	}{
		{`{"a":"x","extra":1}`, "extra is not in the schema"},
		{`{"n":1}`, "a is required"},
		{`{"a":"x","n":"1"}`, "n is a string, want integer"},
		{`{"a":"x","n":1.5}`, "n is 1.5, want integer"},
		{`{"a":"z"}`, `a is "z", not one of`},
		{`{"a":"x","p":"node:"}`, "does not match"},
	} {
		var data any
		_ = json.Unmarshal([]byte(c.data), &data)
		got := strings.Join(schemaProblems(schema, data, "t"), "; ")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.data, got, c.want)
		}
	}
	var ok any
	_ = json.Unmarshal([]byte(`{"a":"y","n":2,"p":"node:fra"}`), &ok)
	if p := schemaProblems(schema, ok, "t"); len(p) != 0 {
		t.Errorf("a payload that fits: %v", p)
	}
}

// schemaName is the part of a schema's name an event type gives:
// session.file_transfer is SessionFileTransfer.
func schemaName(t string) string {
	var b strings.Builder
	for _, part := range regexp.MustCompile(`[._]`).Split(t, -1) {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

// schemaProblems checks value against a schema of openapi.json's
// webhooks: object members, required members, types, enums and patterns.
func schemaProblems(schema map[string]any, value any, where string) []string {
	var out []string
	if !typeFits(schema["type"], value) {
		return []string{fmt.Sprintf("%s is %s, want %v", where, describe(value), schema["type"])}
	}
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if e == value {
				found = true
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("%s is %q, not one of %v", where, value, enum))
		}
	}
	if pattern, ok := schema["pattern"].(string); ok {
		if text, isText := value.(string); isText && !regexp.MustCompile(pattern).MatchString(text) {
			out = append(out, fmt.Sprintf("%s is %q and does not match %s", where, text, pattern))
		}
	}
	obj, isObj := value.(map[string]any)
	props, hasProps := schema["properties"].(map[string]any)
	if !isObj || !hasProps {
		return out
	}
	for _, r := range asList(schema["required"]) {
		if _, has := obj[r]; !has {
			out = append(out, fmt.Sprintf("%s.%s is required", where, r))
		}
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sub, ok := props[k].(map[string]any)
		if !ok {
			out = append(out, fmt.Sprintf("%s.%s is not in the schema", where, k))
			continue
		}
		out = append(out, schemaProblems(sub, obj[k], where+"."+k)...)
	}
	return out
}

func asList(v any) []string {
	var out []string
	for _, x := range toAnyList(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toAnyList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

// typeFits reports whether value is of the schema type t (a name, a list
// of names, or none).
func typeFits(t any, value any) bool {
	names := asList(t)
	if s, ok := t.(string); ok {
		names = []string{s}
	}
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		switch n {
		case "string":
			if _, ok := value.(string); ok {
				return true
			}
		case "integer":
			if f, ok := value.(float64); ok && f == math.Trunc(f) {
				return true
			}
		case "number":
			if _, ok := value.(float64); ok {
				return true
			}
		case "boolean":
			if _, ok := value.(bool); ok {
				return true
			}
		case "object":
			if _, ok := value.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := value.([]any); ok {
				return true
			}
		case "null":
			if value == nil {
				return true
			}
		}
	}
	return false
}

func describe(v any) string {
	switch x := v.(type) {
	case string:
		return "a string"
	case float64:
		return fmt.Sprint(x)
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}
