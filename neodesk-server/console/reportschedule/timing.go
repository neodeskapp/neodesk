// Package reportschedule mails saved reports on a schedule: its timing,
// its store and the job that sends what is due.
package reportschedule

import (
	"regexp"
	"strconv"
	"time"
)

// The frequencies of a schedule.
const (
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"
)

// Timing is when a schedule runs: every day, every week on a weekday or
// every month on a day, at a time of day in the server's time zone.
type Timing struct {
	Frequency string
	// Weekday is the day of a weekly schedule, 0 (Sunday) to 6.
	Weekday int
	// Day is the day of a monthly schedule, 1 to 31. A month with fewer
	// days runs on its last day.
	Day int
	// TimeOfDay is "HH:MM".
	TimeOfDay string
}

// clockTime is a time of day as "HH:MM", 00:00 to 23:59.
var clockTime = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Valid reports whether the timing names a frequency, a time of day and,
// for a weekly or monthly schedule, its day.
func (t Timing) Valid() bool {
	if !clockTime.MatchString(t.TimeOfDay) {
		return false
	}
	switch t.Frequency {
	case Daily:
		return true
	case Weekly:
		return t.Weekday >= 0 && t.Weekday <= 6
	case Monthly:
		return t.Day >= 1 && t.Day <= 31
	}
	return false
}

// searchDays is how far the search for a slot goes: two months hold a slot
// of every timing.
const searchDays = 63

// runsOn reports whether the schedule runs on the day of the calendar.
func (t Timing) runsOn(year int, month time.Month, day int, loc *time.Location) bool {
	switch t.Frequency {
	case Weekly:
		return int(time.Date(year, month, day, 12, 0, 0, 0, loc).Weekday()) == t.Weekday
	case Monthly:
		// day 0 of the next month is the last day of this one
		last := time.Date(year, month+1, 0, 12, 0, 0, 0, loc).Day()
		return day == min(t.Day, last)
	}
	return true
}

// slot is the time of day on a day of the calendar. A time the clocks skip
// or show twice that day is one of the two times Go picks, so a day has
// one slot either way.
func (t Timing) slot(year int, month time.Month, day int, loc *time.Location) time.Time {
	hour, _ := strconv.Atoi(t.TimeOfDay[:2])
	minute, _ := strconv.Atoi(t.TimeOfDay[3:])
	return time.Date(year, month, day, hour, minute, 0, 0, loc)
}

// LastSlot is the latest time at or before now at which the schedule runs,
// read on a clock in loc.
func (t Timing) LastSlot(now time.Time, loc *time.Location) time.Time {
	year, month, day := now.In(loc).Date()
	for back := 0; back <= searchDays; back++ {
		y, m, d := time.Date(year, month, day-back, 12, 0, 0, 0, loc).Date()
		if !t.runsOn(y, m, d, loc) {
			continue
		}
		if slot := t.slot(y, m, d, loc); !slot.After(now) {
			return slot
		}
	}
	return time.Time{}
}

// NextSlot is the first time after the given one at which the schedule
// runs.
func (t Timing) NextSlot(after time.Time, loc *time.Location) time.Time {
	year, month, day := after.In(loc).Date()
	for ahead := 0; ahead <= searchDays; ahead++ {
		y, m, d := time.Date(year, month, day+ahead, 12, 0, 0, 0, loc).Date()
		if !t.runsOn(y, m, d, loc) {
			continue
		}
		if slot := t.slot(y, m, d, loc); slot.After(after) {
			return slot
		}
	}
	return time.Time{}
}

// Period is the time a run at slot reports on, from its start up to but
// not including its end: the day before a daily run, the seven days before
// the day of a weekly run, the calendar month before the month of a
// monthly run. Days start at midnight in loc, so a day the clocks change
// has 23 or 25 hours.
func (t Timing) Period(slot time.Time, loc *time.Location) (from, to time.Time) {
	year, month, day := slot.In(loc).Date()
	switch t.Frequency {
	case Weekly:
		return time.Date(year, month, day-7, 0, 0, 0, 0, loc), time.Date(year, month, day, 0, 0, 0, 0, loc)
	case Monthly:
		return time.Date(year, month-1, 1, 0, 0, 0, 0, loc), time.Date(year, month, 1, 0, 0, 0, 0, loc)
	}
	return time.Date(year, month, day-1, 0, 0, 0, 0, loc), time.Date(year, month, day, 0, 0, 0, 0, loc)
}

// Due is the slot a schedule has to run now: its latest slot, when that
// lies after the time its timing was set and after the slot of its last
// run. A schedule that missed several slots while the server was down has
// one due, the latest, so it sends one report and not one per missed slot.
func (t Timing) Due(now, since time.Time, lastRun time.Time, loc *time.Location) (time.Time, bool) {
	slot := t.LastSlot(now, loc)
	if slot.IsZero() || !slot.After(since) || !slot.After(lastRun) {
		return time.Time{}, false
	}
	return slot, true
}
