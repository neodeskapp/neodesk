package brandmail

import (
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/humanize"
	"github.com/neodeskapp/neodesk/neodesk-server/serverzone"
)

// Zone is where a reader's times are said: the account's time zone (an
// IANA name such as "Europe/Berlin") when it has one the server can load,
// else the server's time zone (SERVER_TIMEZONE). An empty, unknown or
// "Local" name gets the server's zone.
func Zone(name string) *time.Location {
	if strings.TrimSpace(name) != "" {
		if loc, err := serverzone.Load(name); err == nil {
			return loc
		}
	}
	return serverzone.Location()
}

// reader is how a mail in lang writes times in loc: the Formats of the
// language's default region (mails have no browser to ask) on its own
// clock. A nil loc is the server's time zone.
func reader(lang string, loc *time.Location) humanize.Reader {
	if loc == nil {
		loc = serverzone.Location()
	}
	return humanize.New(humanize.Prefs{Language: lang, Zone: loc})
}

// Date is the day of t in loc as a long date in lang's default region:
// "3 December 2026", "3. Dezember 2026".
func Date(t time.Time, lang string, loc *time.Location) string {
	return reader(lang, loc).LongDate(t)
}

// DateTime is t in loc as a date and time in lang's default region, with
// the zone's name: "3 Dec 2026, 01:12 CET", "03.12.2026, 01:12 CET". A
// mail never shows a bare UTC timestamp; the zone is the reader's (Zone).
func DateTime(t time.Time, lang string, loc *time.Location) string {
	r := reader(lang, loc)
	return r.DateTime(t) + " " + r.ZoneLabel(t)
}
