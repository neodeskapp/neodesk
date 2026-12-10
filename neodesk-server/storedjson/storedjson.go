// Package storedjson renames members of JSON the server stored, for the
// migrations that give stored data the names of the formats standard. It
// parses the JSON, so a member is found however the text was spaced, and a
// string that happens to hold an old name stays as it is.
package storedjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// Change is the new name of a member and the factor its number is
// multiplied by (0 or 1 keeps the number).
type Change struct {
	Name   string
	Factor float64
}

// Rename returns text with every member named in changes renamed, at any
// depth, and its number scaled; changed says whether anything changed.
// Members keep their order and the values of other members their text; the
// result is compact. An old member whose new name is in the same object is
// dropped: the new one wins.
func Rename(text string, changes map[string]Change) (out string, changed bool, err error) {
	raw, changed, err := rename(bytes.TrimSpace([]byte(text)), changes)
	if err != nil {
		return text, false, err
	}
	if !changed {
		return text, false, nil
	}
	return string(raw), true, nil
}

func rename(raw []byte, changes map[string]Change) ([]byte, bool, error) {
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return raw, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if _, err := dec.Token(); err != nil {
		return nil, false, err
	}
	var out bytes.Buffer
	changed := false
	if raw[0] == '[' {
		out.WriteByte('[')
		for i := 0; dec.More(); i++ {
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return nil, false, err
			}
			value, c, err := rename(elem, changes)
			if err != nil {
				return nil, false, err
			}
			changed = changed || c
			if i > 0 {
				out.WriteByte(',')
			}
			out.Write(compact(value))
		}
		out.WriteByte(']')
		return out.Bytes(), changed, nil
	}
	type member struct {
		name  string
		value json.RawMessage
	}
	var members []member
	present := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		name, ok := tok.(string)
		if !ok {
			return nil, false, fmt.Errorf("storedjson: member name %v", tok)
		}
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, false, err
		}
		members = append(members, member{name, elem})
		present[name] = true
	}
	out.WriteByte('{')
	written := 0
	for _, m := range members {
		name := m.name
		value, c, err := rename(m.value, changes)
		if err != nil {
			return nil, false, err
		}
		changed = changed || c
		if change, ok := changes[name]; ok {
			if present[change.Name] {
				// The new name is there too: it wins, the old member goes
				changed = true
				continue
			}
			name, changed = change.Name, true
			value = scaled(value, change.Factor)
		}
		if written > 0 {
			out.WriteByte(',')
		}
		written++
		key, _ := json.Marshal(name)
		out.Write(key)
		out.WriteByte(':')
		out.Write(compact(value))
	}
	out.WriteByte('}')
	return out.Bytes(), changed, nil
}

// scaled is value times factor when value is a number and factor is not
// 0 or 1; any other value stays as it is.
func scaled(value []byte, factor float64) []byte {
	if factor == 0 || factor == 1 {
		return value
	}
	n, err := strconv.ParseFloat(string(bytes.TrimSpace(value)), 64)
	if err != nil {
		return value
	}
	return []byte(strconv.FormatFloat(n*factor, 'f', -1, 64))
}

func compact(value []byte) []byte {
	var b bytes.Buffer
	if err := json.Compact(&b, value); err != nil {
		return value
	}
	return b.Bytes()
}
