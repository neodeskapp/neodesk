// Package brandmode names the server's branding mode and where it is
// stored. The mode is one setting for the whole server, and both branding
// stores obey it: the console's appearance (console/branding) and the
// client branding the API server sends to the NeoDesk apps (api).
//
// The mode is the row "branding_mode" of server_config, the table both
// sides read. See console/branding/storage.md.
package brandmode

import (
	"encoding/json"
	"strings"
)

// Key is the server_config key of the mode.
const Key = "branding_mode"

const (
	// NeoDesk is the default mode: name, logo and colours are NeoDesk's.
	// What a hoster stored stays stored and is not applied.
	NeoDesk = "neodesk"
	// Custom applies what the hoster stored. A field left empty falls back
	// to the NeoDesk default of that field.
	Custom = "custom"
)

// Valid reports whether mode is one of the two modes.
func Valid(mode string) bool {
	return mode == NeoDesk || mode == Custom
}

// Client branding defaults, which the API server sends in NeoDesk mode.
const (
	DefaultCompanyName = "NeoDesk"
	DefaultAccentColor = "#4f6ef7"
)

// ClientKeys are the server_config keys that hold the client branding,
// without its revision.
var ClientKeys = []string{
	"branding_company_name", "branding_phone", "branding_email", "branding_website",
	"branding_accent_color", "branding_support_contact", "branding_colors", "branding_logo",
	"branding_icon",
}

// ClientCustomised reports whether the stored client branding differs
// from the defaults. get returns the stored value of a server_config key,
// "" when there is none. It decides the mode of a server that has none
// stored yet: a server that was given a name, a contact, a colour, a logo
// or an icon of its own starts in custom mode.
func ClientCustomised(get func(key string) string) bool {
	for _, key := range ClientKeys {
		value := strings.TrimSpace(get(key))
		if value == "" {
			continue
		}
		switch key {
		case "branding_company_name":
			if !strings.EqualFold(value, DefaultCompanyName) {
				return true
			}
		case "branding_accent_color":
			if !strings.EqualFold(value, DefaultAccentColor) {
				return true
			}
		case "branding_colors":
			var colors map[string]string
			if json.Unmarshal([]byte(value), &colors) != nil {
				continue
			}
			for _, colour := range colors {
				if strings.TrimSpace(colour) != "" {
					return true
				}
			}
		case "branding_logo", "branding_icon":
			var logo struct {
				DataBase64 string `json:"data_base64"`
				URL        string `json:"url"`
			}
			if json.Unmarshal([]byte(value), &logo) == nil && (logo.DataBase64 != "" || logo.URL != "") {
				return true
			}
		default:
			return true
		}
	}
	return false
}
