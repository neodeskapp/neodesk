package branding

import "strings"

// newerSettings are the settings the Node console never had, added with
// the hoster branding (the logo for dark backgrounds, the square icon and
// the logo for mails). The recordings of the Node console in testdata
// cannot hold them, so the oracle tests compare only the recorded keys:
// recordedOnly takes these out of what Go made before the comparison.
// Everything else about them is tested in pictures_test.go.
var newerSettings = map[string]bool{"logo_dark_url": true, "icon_url": true, "mail_logo_url": true}

// recordedOnly is a copy of value without the newer settings, at any depth.
func recordedOnly(value any) any {
	switch v := value.(type) {
	case *Object:
		out := NewObject()
		for _, key := range v.Keys() {
			if newerSettings[key] {
				continue
			}
			item, _ := v.Get(key)
			out.Set(key, recordedOnly(item))
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = recordedOnly(item)
		}
		return out
	}
	return value
}

// recordedJSON is JSON text, such as the data of a profile, without the
// newer settings. Text that holds none of them is returned as it is.
func recordedJSON(text string) string {
	for key := range newerSettings {
		if strings.Contains(text, `"`+key+`"`) {
			value, err := ParseJSON([]byte(text))
			if err != nil {
				return text
			}
			return Stringify(recordedOnly(value))
		}
	}
	return text
}
