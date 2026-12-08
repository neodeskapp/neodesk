package api

import (
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// Responses on the server itself (PLAN D4): a correlation alert of
// Wazuh about this installation's own events bans the address it names
// through the blocklist, for a time. A ban made this way is in the log
// of automatic responses (kind address_ban, with its end), and the
// response sweep lifts it at its end, unless a person changed the entry
// meanwhile (its reason no longer starts with autoBanReason).

// autoBanReason starts the blocklist reason of a ban a rule made.
const autoBanReason = "Banned by rule until "

// The bounds of a ban's length.
const (
	AutoBanMinutesDefault = 60
	AutoBanMinutesMax     = 7 * 24 * 60
)

// AddressBan is a ban a rule asks for.
type AddressBan struct {
	IP      string
	Minutes int
	// Source names the rule ("wazuh:117900"), SourceName its words
	Source     string
	SourceName string
	Alert      string
	// Protected are addresses never banned: those of the signed-in
	// administrators' sessions
	Protected []string
}

// BanByRule bans an address for a rule. It never bans a loopback,
// unspecified or private-use address of the server's own, an address of
// the server's trusted proxies, or a protected one; an address already
// on the blocklist is left as it is.
func (s *Server) BanByRule(b AddressBan) AutoResult {
	entry := &db.ResponseAutoEntry{Kind: "address_ban", Source: b.Source, SourceName: b.SourceName, Account: "system", Alert: b.Alert}
	finish := func(outcome, reason string) AutoResult {
		entry.Outcome, entry.Reason = outcome, reason
		if err := s.db.Response().AddResponseAuto(entry); err != nil {
			log.Printf("[response] the log of automatic responses: %v", err)
		}
		return AutoResult{Outcome: outcome, Reason: reason}
	}
	ip := net.ParseIP(strings.TrimSpace(b.IP))
	if ip == nil {
		return finish(db.ResponseAutoRefused, "no address to ban")
	}
	entry.DeviceID = "" // a ban is about an address, not a device
	addr := ip.String()
	entry.Reason = addr
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return finish(db.ResponseAutoRefused, "not an address a ban may name: "+addr)
	}
	for _, n := range s.cfg.TrustedProxies {
		if n.Contains(ip) {
			return finish(db.ResponseAutoRefused, "an address of the server's trusted proxies: "+addr)
		}
	}
	for _, p := range b.Protected {
		if q := net.ParseIP(p); q != nil && q.Equal(ip) {
			return finish(db.ResponseAutoRefused, "the address of a signed-in administrator's session: "+addr)
		}
	}
	if s.blocklist == nil {
		return finish(db.ResponseAutoSkipped, "this server keeps no blocklist")
	}
	if s.blocklist.IsIPBlocked(addr) {
		return finish(db.ResponseAutoSkipped, "already on the blocklist: "+addr)
	}
	minutes := b.Minutes
	if minutes <= 0 {
		minutes = AutoBanMinutesDefault
	}
	minutes = min(minutes, AutoBanMinutesMax)
	until := time.Now().Add(time.Duration(minutes) * time.Minute).UTC()
	entry.Until = until.Format(time.RFC3339)
	reason := autoBanReason + entry.Until + ": " + b.SourceName
	if err := s.blocklist.BlockIP(addr, cut(reason, 200)); err != nil {
		return finish(db.ResponseAutoRefused, err.Error())
	}
	entry.ActionID = "ip:" + addr
	return finish(db.ResponseAutoIssued, fmt.Sprintf("%s banned for %d minutes", addr, minutes))
}

// liftAutoBans lifts the bans a rule made whose end passed.
func (s *Server) liftAutoBans(now time.Time) {
	if s.blocklist == nil {
		return
	}
	list, err := s.db.Response().ListResponseAuto("", db.ResponseAutoIssued, 500)
	if err != nil {
		return
	}
	for _, e := range list {
		if e.Kind != "address_ban" || e.Until == "" || !strings.HasPrefix(e.ActionID, "ip:") {
			continue
		}
		until, err := time.Parse(time.RFC3339, e.Until)
		if err != nil || until.After(now) {
			continue
		}
		addr := strings.TrimPrefix(e.ActionID, "ip:")
		for _, b := range s.blocklist.List() {
			if b.Value == addr && strings.HasPrefix(b.Reason, autoBanReason+e.Until) {
				s.blocklist.UnblockIP(addr)
			}
		}
		e.Outcome = db.ResponseAutoLifted
		_ = s.db.Response().UpdateResponseAuto(e)
	}
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
