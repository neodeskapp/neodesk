// Package serverzone holds the server's time zone, SERVER_TIMEZONE: the
// zone of everything the server schedules or groups by day, such as
// billing periods, maintenance windows, reports, alerts, mail summaries,
// fleet schedules, backups and the dates in file names.
//
// The zone is UTC until the start sets it. It never follows the zone of
// the process (time.Local, TZ, /etc/localtime): a server moved to another
// host keeps its days. Places with a zone of their own (a maintenance
// rule, an integration channel, a user's profile) keep using theirs.
package serverzone

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// EnvVar is the variable the zone is read from.
const EnvVar = "SERVER_TIMEZONE"

var current atomic.Pointer[time.Location]

// Location is the server's time zone, UTC while none is set. Read it each
// time it is needed: a save on the console's time settings changes it
// while the server runs.
func Location() *time.Location {
	if loc := current.Load(); loc != nil {
		return loc
	}
	return time.UTC
}

// Name is the IANA name of the server's time zone ("UTC",
// "Europe/Berlin").
func Name() string {
	return Location().String()
}

// Set makes loc the server's time zone; nil is UTC.
func Set(loc *time.Location) {
	if loc == nil {
		loc = time.UTC
	}
	current.Store(loc)
}

// Swap sets loc and returns a function that puts the previous zone back,
// for tests: t.Cleanup(serverzone.Swap(auckland)). Tests that swap the
// zone must not run in parallel with tests that read it.
func Swap(loc *time.Location) (restore func()) {
	previous := current.Load()
	Set(loc)
	return func() { current.Store(previous) }
}

// Load reads a zone name as SERVER_TIMEZONE takes it: an IANA name such
// as Europe/Berlin, trimmed; empty is UTC. "Local", the zone of the
// process, is refused like any name the zone database doesn't have.
func Load(name string) (*time.Location, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return time.UTC, nil
	}
	if name != "Local" {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc, nil
		}
	}
	return nil, fmt.Errorf("%s=%q is not a time zone: use an IANA name such as Europe/Berlin or America/New_York, or UTC", EnvVar, name)
}
