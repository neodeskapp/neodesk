package generator

import (
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/branding"
)

// The badge on the public download page: the server's answer in custom
// mode, and in NeoDesk mode only on a page that shows a company of its
// own. The stored switch counts only on a server that may hide the badge.
func TestDownloadPagePoweredBy(t *testing.T) {
	settings := func(value string) *branding.Object {
		o := branding.DefaultBranding()
		o.Set("agentShowPoweredBy", value)
		return o
	}
	for _, c := range []struct {
		name              string
		inEffect, stored  string
		ownBrand, mayHide bool
		want              bool
	}{
		{name: "custom mode", inEffect: "true", stored: "true", want: true},
		{name: "custom mode, switch stored off, gate closed", inEffect: "true", stored: "false", want: true},
		{name: "custom mode, switch off, gate open", inEffect: "false", stored: "false", mayHide: true, want: false},
		{name: "NeoDesk mode, NeoDesk's own page", inEffect: "false", stored: "true", want: false},
		{name: "NeoDesk mode, a company's page", inEffect: "false", stored: "true", ownBrand: true, want: true},
		{name: "NeoDesk mode, a company's page, switch stored off, gate closed", inEffect: "false", stored: "false", ownBrand: true, want: true},
		{name: "NeoDesk mode, a company's page, switch off, gate open", inEffect: "false", stored: "false", ownBrand: true, mayHide: true, want: false},
		{name: "NeoDesk mode, a company's page, switch on, gate open", inEffect: "false", stored: "true", ownBrand: true, mayHide: true, want: true},
	} {
		if got := downloadPagePoweredBy(settings(c.inEffect), settings(c.stored), c.ownBrand, c.mayHide); got != c.want {
			t.Errorf("%s: badge %v, want %v", c.name, got, c.want)
		}
	}
}
