package devicefields

import (
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Tags of the form name:value can become fields: one text field per name,
// each device's value taken from its tag. The tags themselves stay.

// TagDevice is a device with its tags, for TagGroups.
type TagDevice struct {
	ID   string
	Name string
	Tags []string
}

// TagGroup is the tags with one name: the field it would become and the
// devices with their values.
type TagGroup struct {
	// Name is the tag name as most devices write it; groups are found by
	// name in any letter case.
	Name  string `json:"name"`
	Key   string `json:"key"`
	Label string `json:"label"`
	Type  string `json:"type"`
	// ExistingKey is the key the name would have had, when a field has it
	// already; Key is then another one.
	ExistingKey string           `json:"existing_key,omitempty"`
	Devices     []TagGroupDevice `json:"devices"`
	// Values are the distinct values, in order.
	Values []string `json:"values"`
	// Conflicts are the devices with more than one value, which keep the
	// group from being converted.
	Conflicts []TagGroupDevice `json:"conflicts"`
	// TooLong are the devices whose value is longer than a text field
	// takes.
	TooLong []TagGroupDevice `json:"too_long"`
}

// TagGroupDevice is one device of a group and its values.
type TagGroupDevice struct {
	DeviceID string   `json:"device_id"`
	Name     string   `json:"name"`
	Values   []string `json:"values"`
}

// Convertible reports whether the group can become a field: no device has
// two values, and every value fits a text field.
func (g *TagGroup) Convertible() bool {
	return len(g.Conflicts) == 0 && len(g.TooLong) == 0
}

// SplitTag splits a tag name:value at its first colon. ok is false for a
// tag without a colon, with an empty name or value, or whose name has no
// letter (a time such as 10:30).
func SplitTag(tag string) (name, value string, ok bool) {
	i := strings.IndexByte(tag, ':')
	if i < 0 {
		return "", "", false
	}
	name, value = cleanText(tag[:i]), cleanText(tag[i+1:])
	if name == "" || value == "" || !strings.ContainsFunc(name, unicode.IsLetter) {
		return "", "", false
	}
	return name, value, true
}

// ProposeKey turns a tag name into a field key: lowercase ASCII letters
// and digits, German umlauts written out, anything else an underscore,
// starting with a letter, at most MaxKey long.
func ProposeKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == 'ä':
			b.WriteString("ae")
		case r == 'ö':
			b.WriteString("oe")
		case r == 'ü':
			b.WriteString("ue")
		case r == 'ß':
			b.WriteString("ss")
		default:
			b.WriteByte('_')
		}
	}
	key := b.String()
	for strings.Contains(key, "__") {
		key = strings.ReplaceAll(key, "__", "_")
	}
	key = strings.Trim(key, "_")
	if key == "" {
		key = "field"
	}
	if key[0] < 'a' || key[0] > 'z' {
		key = "f_" + key
	}
	return trimKey(key, MaxKey)
}

func trimKey(key string, max int) string {
	if len(key) > max {
		key = strings.TrimRight(key[:max], "_")
	}
	return key
}

// freeKey is key, or key_2, key_3 ... when taken has it.
func freeKey(key string, taken map[string]bool) string {
	if !taken[key] {
		return key
	}
	for n := 2; ; n++ {
		suffix := "_" + strconv.Itoa(n)
		candidate := trimKey(key, MaxKey-len(suffix)) + suffix
		if !taken[candidate] {
			return candidate
		}
	}
}

// TagGroups finds the tags name:value on the devices and groups them by
// name, in order of name. Each group proposes a key that no field in
// fields has and no other group takes, and the name as label.
func TagGroups(devices []TagDevice, fields []*Field) []*TagGroup {
	type group struct {
		spellings map[string]int
		values    map[string]map[string]bool // device -> values by lower case
		shown     map[string][]string        // device -> values as written
		names     map[string]string
		order     []string
	}
	groups := map[string]*group{}
	for _, d := range devices {
		for _, tag := range d.Tags {
			name, value, ok := SplitTag(tag)
			if !ok {
				continue
			}
			id := strings.ToLower(name)
			g := groups[id]
			if g == nil {
				g = &group{spellings: map[string]int{}, values: map[string]map[string]bool{}, shown: map[string][]string{}, names: map[string]string{}}
				groups[id] = g
			}
			if g.values[d.ID] == nil {
				g.values[d.ID] = map[string]bool{}
				g.order = append(g.order, d.ID)
				g.names[d.ID] = d.Name
				g.spellings[name]++
			}
			if g.values[d.ID][strings.ToLower(value)] {
				continue
			}
			g.values[d.ID][strings.ToLower(value)] = true
			g.shown[d.ID] = append(g.shown[d.ID], value)
		}
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	taken := map[string]bool{}
	for _, f := range fields {
		taken[f.Key] = true
	}
	out := make([]*TagGroup, 0, len(ids))
	for _, id := range ids {
		g := groups[id]
		tg := &TagGroup{Name: mostUsed(g.spellings), Type: TypeText, Devices: []TagGroupDevice{}, Values: []string{},
			Conflicts: []TagGroupDevice{}, TooLong: []TagGroupDevice{}}
		tg.Label = upperFirst(tg.Name)
		if chars(tg.Label) > MaxLabel {
			tg.Label = string([]rune(tg.Label)[:MaxLabel])
		}
		proposed := ProposeKey(tg.Name)
		tg.Key = freeKey(proposed, taken)
		if tg.Key != proposed && fieldHasKey(fields, proposed) {
			tg.ExistingKey = proposed
		}
		taken[tg.Key] = true
		seen := map[string]bool{}
		sort.Strings(g.order)
		for _, device := range g.order {
			values := g.shown[device]
			gd := TagGroupDevice{DeviceID: device, Name: g.names[device], Values: values}
			tg.Devices = append(tg.Devices, gd)
			if len(values) > 1 {
				tg.Conflicts = append(tg.Conflicts, gd)
			}
			for _, v := range values {
				if chars(v) > MaxText {
					tg.TooLong = append(tg.TooLong, gd)
					break
				}
			}
			for _, v := range values {
				if !seen[strings.ToLower(v)] {
					seen[strings.ToLower(v)] = true
					tg.Values = append(tg.Values, v)
				}
			}
		}
		sort.Strings(tg.Values)
		out = append(out, tg)
	}
	return out
}

// upperFirst is s with its first letter in upper case: a label proposed
// from the tag "cost center" reads "Cost center".
func upperFirst(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+utf8.RuneLen(r):]
	}
	return s
}

func fieldHasKey(fields []*Field, key string) bool {
	for _, f := range fields {
		if f.Key == key {
			return true
		}
	}
	return false
}

// mostUsed is the spelling most devices use, the first in order on a tie.
func mostUsed(spellings map[string]int) string {
	best, n := "", -1
	for s, c := range spellings {
		if c > n || (c == n && s < best) {
			best, n = s, c
		}
	}
	return best
}
