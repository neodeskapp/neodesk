package storetest

import "regexp"

// unitNames are the members Node named without the unit of the formats
// standard, and their API names now, where the value stayed the same.
var unitNames = map[string]string{
	"duration_secs":     "duration_seconds",
	"total_active_secs": "total_active_seconds",
	"total_secs":        "total_seconds",
	"cooldown_secs":     "cooldown_seconds",
	"duration_min":      "duration_minutes",
	"grace_min":         "grace_minutes",
}

// unitMember is a member of a JSON object, its name in group 1.
var unitMember = regexp.MustCompile(`"([A-Za-z_]+)":`)

// UnitNames is a JSON text of Node with its members named as the API
// names them now (unitNames).
func UnitNames(body string) string {
	return unitMember.ReplaceAllStringFunc(body, func(m string) string {
		if name, ok := unitNames[unitMember.FindStringSubmatch(m)[1]]; ok {
			return `"` + name + `":`
		}
		return m
	})
}
