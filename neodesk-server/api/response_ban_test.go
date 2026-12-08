package api

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/security"
)

// The ban after many failed sign-ins never takes an address of the
// server's trusted proxies or of a signed-in administrator's session; it
// bans any other for its time, and the sweep lifts it at its end, unless
// a person changed the entry meanwhile.
func TestBanByRuleSparesProxiesAndAdmins(t *testing.T) {
	srv, database := newInternalServer(t, func(c *config.Config) {
		_, proxies, _ := net.ParseCIDR("203.0.113.0/28")
		c.TrustedProxies = append(c.TrustedProxies, proxies)
	})
	bl := security.NewBlocklist()
	srv.SetBlocklist(bl)
	ban := func(ip string) AutoResult {
		return srv.BanByRule(AddressBan{IP: ip, Minutes: 30, Source: "wazuh:117900", SourceName: "Ban after many failed sign-ins",
			Alert: "alert of rule 117900", Protected: []string{"198.51.100.20", "2001:db8::20"}})
	}
	for _, c := range []struct{ ip, why string }{
		{"203.0.113.5", "trusted proxies"},
		{"198.51.100.20", "signed-in administrator"},
		{"2001:db8:0:0::20", "signed-in administrator"},
		{"127.0.0.1", "not an address"},
		{"", "no address"},
	} {
		if res := ban(c.ip); res.Outcome != db.ResponseAutoRefused || !strings.Contains(res.Reason, c.why) {
			t.Errorf("%q: %+v", c.ip, res)
		}
		if c.ip != "" && bl.IsIPBlocked(c.ip) {
			t.Errorf("%s was banned", c.ip)
		}
	}
	if res := ban("198.51.100.77"); res.Outcome != db.ResponseAutoIssued || !bl.IsIPBlocked("198.51.100.77") {
		t.Fatalf("a plain address: %+v", res)
	}
	if res := ban("198.51.100.77"); res.Outcome != db.ResponseAutoSkipped {
		t.Fatalf("banned twice: %+v", res)
	}
	// A second address whose entry a person replaced: not lifted
	if res := ban("198.51.100.78"); res.Outcome != db.ResponseAutoIssued {
		t.Fatal(res)
	}
	bl.UnblockIP("198.51.100.78")
	_ = bl.BlockIP("198.51.100.78", "blocked by hand")
	srv.liftAutoBans(time.Now().Add(29 * time.Minute))
	if !bl.IsIPBlocked("198.51.100.77") {
		t.Fatal("lifted before its end")
	}
	srv.liftAutoBans(time.Now().Add(31 * time.Minute))
	if bl.IsIPBlocked("198.51.100.77") {
		t.Fatal("not lifted at its end")
	}
	if !bl.IsIPBlocked("198.51.100.78") {
		t.Fatal("a person's entry was lifted")
	}
	logged, _ := database.Response().ListResponseAuto("wazuh:117900", "", 20)
	refused, lifted := 0, 0
	for _, e := range logged {
		switch e.Outcome {
		case db.ResponseAutoRefused:
			refused++
		case "lifted":
			lifted++
		}
	}
	if refused != 5 || lifted != 2 {
		t.Fatalf("log: %d refused, %d lifted", refused, lifted)
	}
}
