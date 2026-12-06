package catalogue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// Outcome is event.outcome of an event of type typ whose action is
// action (the audit action of an audit entry or sign-in, otherwise the
// type with an underscore for the dot): unknown while a sign-in waits for
// its second factor, failure for the sign-in types that failed and for
// actions and types that describe something that did not go through,
// success otherwise.
func Outcome(typ, action string) string {
	switch {
	case typ == "signin.second_factor_required":
		return "unknown"
	case typ == "signin.failed", typ == "signin.blocked", typ == "signin.locked_out", typ == "signin.second_factor_failed",
		action == "audit_chain_broken", failed.MatchString(action):
		return "failure"
	}
	return "success"
}

// Severity is event.severity of an event whose rule has the level:
// critical from level 10, warning from 7, info below.
func Severity(level int) string {
	switch {
	case level >= 10:
		return "critical"
	case level >= 7:
		return "warning"
	}
	return "info"
}

// children are the rules under each rule in offset order, the order the
// content pack writes them in and Wazuh tries them.
var children = func() map[int][]Rule {
	var rules []Rule
	rules = append(rules, Categories()...)
	for _, r := range all {
		if r.Parent != NoParent {
			rules = append(rules, Rule{Offset: r.Offset, Parent: r.Parent, Match: r.Match, Category: r.Category, Description: r.Description})
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Offset < rules[j].Offset })
	out := map[int][]Rule{}
	for _, r := range rules {
		out[r.Parent] = append(out[r.Parent], r)
	}
	return out
}()

// Reach walks a line down the rule tree and returns the offset of the
// rule it ends at: from the root, at every rule the first child in offset
// order whose predicates all hold, until no child holds. A line that
// fails Check is an error; so is one the root rule doesn't take. A field
// the line doesn't have fails a predicate even when it is negated, as in
// Wazuh.
//
// Use RowAt to see which row the offset belongs to. An audit action
// without a row of its own ends at its type's rule (audit.entry or a
// signin.* type), which is the fallback the tree is built for.
func Reach(line []byte) (int, error) {
	if err := Check(line); err != nil {
		return NoParent, err
	}
	values, err := flatten(line)
	if err != nil {
		return NoParent, err
	}
	return walk(values, Root(), children)
}

// walk goes from root down children as Reach describes.
func walk(values map[string]string, root Rule, children map[int][]Rule) (int, error) {
	if !holdsAll(root.Match, values) {
		return NoParent, fmt.Errorf("the root rule doesn't take the line")
	}
	at := root.Offset
	for depth := 0; depth < 10; depth++ {
		next := NoParent
		for _, c := range children[at] {
			if holdsAll(c.Match, values) {
				next = c.Offset
				break
			}
		}
		if next == NoParent {
			return at, nil
		}
		at = next
	}
	return NoParent, fmt.Errorf("the rule tree is deeper than 10")
}

// RowAt returns the row whose rule has the offset; false for the root,
// a category rule or an offset no row has.
func RowAt(offset int) (Row, bool) {
	for _, r := range all {
		if r.Offset == offset {
			return r.clone(), true
		}
	}
	return Row{}, false
}

// holdsAll reports whether every predicate holds, as Wazuh reads them: a
// field the line doesn't have fails the predicate, negated or not.
func holdsAll(m []Predicate, values map[string]string) bool {
	for _, p := range m {
		v, ok := values[p.Field]
		if !ok || (v == p.Value) == p.Negate {
			return false
		}
	}
	return true
}

// flatten gives every leaf of a line by its dotted path, a number as its
// digits.
func flatten(line []byte) (map[string]string, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	out := map[string]string{}
	var walk func(prefix string, v map[string]any)
	walk = func(prefix string, v map[string]any) {
		for k, x := range v {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			switch x := x.(type) {
			case map[string]any:
				walk(p, x)
			case string:
				out[p] = x
			case json.Number:
				out[p] = x.String()
			}
		}
	}
	walk("", m)
	return out, nil
}
