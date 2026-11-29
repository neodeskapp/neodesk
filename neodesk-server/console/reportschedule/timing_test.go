package reportschedule

import (
	"testing"
	"time"
)

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func at(t *testing.T, loc *time.Location, text string) time.Time {
	t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", text, loc)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTimingValid(t *testing.T) {
	for _, c := range []struct {
		timing Timing
		want   bool
	}{
		{Timing{Frequency: Daily, TimeOfDay: "08:00"}, true},
		{Timing{Frequency: Daily, TimeOfDay: "24:00"}, false},
		{Timing{Frequency: Daily, TimeOfDay: "8:00"}, false},
		{Timing{Frequency: Weekly, Weekday: 6, TimeOfDay: "23:59"}, true},
		{Timing{Frequency: Weekly, Weekday: 7, TimeOfDay: "08:00"}, false},
		{Timing{Frequency: Weekly, Weekday: -1, TimeOfDay: "08:00"}, false},
		{Timing{Frequency: Monthly, Day: 31, TimeOfDay: "00:00"}, true},
		{Timing{Frequency: Monthly, Day: 0, TimeOfDay: "08:00"}, false},
		{Timing{Frequency: Monthly, Day: 32, TimeOfDay: "08:00"}, false},
		{Timing{Frequency: "hourly", TimeOfDay: "08:00"}, false},
	} {
		if got := c.timing.Valid(); got != c.want {
			t.Errorf("%+v valid %v, want %v", c.timing, got, c.want)
		}
	}
}

// A monthly schedule on day 31 runs on the last day of a shorter month.
func TestMonthlySlotsAtMonthEnds(t *testing.T) {
	loc := zone(t, "Europe/Berlin")
	timing := Timing{Frequency: Monthly, Day: 31, TimeOfDay: "08:00"}
	slot := at(t, loc, "2027-12-31 08:00")
	for _, want := range []string{
		"2028-01-31 08:00",
		"2028-02-29 08:00", // a leap year
		"2028-03-31 08:00",
		"2028-04-30 08:00",
		"2028-05-31 08:00",
	} {
		slot = timing.NextSlot(slot, loc)
		if !slot.Equal(at(t, loc, want)) {
			t.Fatalf("next slot %v, want %s", slot, want)
		}
	}
	if got := timing.NextSlot(at(t, loc, "2027-02-01 00:00"), loc); !got.Equal(at(t, loc, "2027-02-28 08:00")) {
		t.Errorf("February 2027: %v", got)
	}
	// the slot of the day itself counts until its minute has passed
	if got := timing.LastSlot(at(t, loc, "2027-02-28 07:59"), loc); !got.Equal(at(t, loc, "2027-01-31 08:00")) {
		t.Errorf("last slot before the run of February: %v", got)
	}
	if got := timing.LastSlot(at(t, loc, "2027-02-28 08:00"), loc); !got.Equal(at(t, loc, "2027-02-28 08:00")) {
		t.Errorf("last slot at the run of February: %v", got)
	}
}

// A monthly report covers the calendar month before the month it runs in,
// whatever its day.
func TestMonthlyPeriodIsTheLastFullMonth(t *testing.T) {
	loc := zone(t, "Europe/Berlin")
	for _, c := range []struct {
		day      int
		slot     string
		from, to string
	}{
		{1, "2027-03-01 08:00", "2027-02-01 00:00", "2027-03-01 00:00"},
		{1, "2028-03-01 08:00", "2028-02-01 00:00", "2028-03-01 00:00"},
		{1, "2027-01-01 08:00", "2026-12-01 00:00", "2027-01-01 00:00"},
		{31, "2027-03-31 08:00", "2027-02-01 00:00", "2027-03-01 00:00"},
		{31, "2027-02-28 08:00", "2027-01-01 00:00", "2027-02-01 00:00"},
		{15, "2027-05-15 08:00", "2027-04-01 00:00", "2027-05-01 00:00"},
	} {
		timing := Timing{Frequency: Monthly, Day: c.day, TimeOfDay: "08:00"}
		from, to := timing.Period(at(t, loc, c.slot), loc)
		if !from.Equal(at(t, loc, c.from)) || !to.Equal(at(t, loc, c.to)) {
			t.Errorf("run %s: period %v to %v, want %s to %s", c.slot, from, to, c.from, c.to)
		}
	}
}

// The period is read on the server's calendar: a run shortly after
// midnight on the 1st is still the last day of the month in UTC east of
// Greenwich, and a run late on the 1st is already the 2nd in UTC west of
// it.
func TestPeriodFollowsTheServersZone(t *testing.T) {
	berlin := zone(t, "Europe/Berlin")
	timing := Timing{Frequency: Monthly, Day: 1, TimeOfDay: "00:30"}
	slot := timing.NextSlot(at(t, berlin, "2026-11-30 12:00"), berlin)
	if want := time.Date(2026, 11, 30, 23, 30, 0, 0, time.UTC); !slot.Equal(want) {
		t.Fatalf("slot %v, want %v", slot.UTC(), want)
	}
	from, to := timing.Period(slot, berlin)
	if !from.Equal(time.Date(2026, 10, 31, 23, 0, 0, 0, time.UTC)) || !to.Equal(time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)) {
		t.Errorf("Berlin: period %v to %v, want November", from.UTC(), to.UTC())
	}

	newYork := zone(t, "America/New_York")
	daily := Timing{Frequency: Daily, TimeOfDay: "23:30"}
	slot = daily.NextSlot(at(t, newYork, "2026-12-01 12:00"), newYork)
	if want := time.Date(2026, 12, 2, 4, 30, 0, 0, time.UTC); !slot.Equal(want) {
		t.Fatalf("slot %v, want %v", slot.UTC(), want)
	}
	from, to = daily.Period(slot, newYork)
	if !from.Equal(time.Date(2026, 11, 30, 5, 0, 0, 0, time.UTC)) || !to.Equal(time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("New York: period %v to %v, want 30 November", from.UTC(), to.UTC())
	}
}

// Days start at local midnight, so the day the clocks go forward has 23
// hours and the week around it an hour less.
func TestPeriodsAcrossAClockChange(t *testing.T) {
	loc := zone(t, "Europe/Berlin")
	daily := Timing{Frequency: Daily, TimeOfDay: "06:00"}
	from, to := daily.Period(at(t, loc, "2027-03-29 06:00"), loc)
	if !from.Equal(at(t, loc, "2027-03-28 00:00")) || to.Sub(from) != 23*time.Hour {
		t.Errorf("daily: %v to %v (%v)", from, to, to.Sub(from))
	}
	from, to = daily.Period(at(t, loc, "2027-11-01 06:00"), loc)
	if !from.Equal(at(t, loc, "2027-10-31 00:00")) || to.Sub(from) != 25*time.Hour {
		t.Errorf("daily in autumn: %v to %v (%v)", from, to, to.Sub(from))
	}
	weekly := Timing{Frequency: Weekly, Weekday: 1, TimeOfDay: "06:00"}
	from, to = weekly.Period(at(t, loc, "2027-03-29 06:00"), loc)
	if !from.Equal(at(t, loc, "2027-03-22 00:00")) || !to.Equal(at(t, loc, "2027-03-29 00:00")) || to.Sub(from) != 7*24*time.Hour-time.Hour {
		t.Errorf("weekly: %v to %v (%v)", from, to, to.Sub(from))
	}
}

func TestWeeklySlots(t *testing.T) {
	loc := zone(t, "Europe/Berlin")
	// 2026-11-29 is a Sunday
	timing := Timing{Frequency: Weekly, Weekday: 1, TimeOfDay: "07:15"}
	if got := timing.NextSlot(at(t, loc, "2026-11-29 10:00"), loc); !got.Equal(at(t, loc, "2026-11-30 07:15")) {
		t.Errorf("next %v", got)
	}
	if got := timing.NextSlot(at(t, loc, "2026-11-30 07:15"), loc); !got.Equal(at(t, loc, "2026-12-07 07:15")) {
		t.Errorf("next after the slot %v", got)
	}
	if got := timing.LastSlot(at(t, loc, "2026-11-30 07:14"), loc); !got.Equal(at(t, loc, "2026-11-23 07:15")) {
		t.Errorf("last %v", got)
	}
}

// Every day has one slot, also the days whose clock skips the time of day
// or shows it twice, and the slots found forwards and backwards are the
// same.
func TestOneSlotPerDayThroughAYear(t *testing.T) {
	for _, name := range []string{"Europe/Berlin", "America/New_York", "Australia/Lord_Howe", "UTC"} {
		loc := zone(t, name)
		for _, timeOfDay := range []string{"00:00", "02:30", "01:30", "23:59"} {
			timing := Timing{Frequency: Daily, TimeOfDay: timeOfDay}
			slot := timing.NextSlot(at(t, loc, "2026-12-31 23:59"), loc)
			for day := 1; day <= 365; day++ {
				if got := slot.In(loc).YearDay(); got != day {
					t.Fatalf("%s %s: slot %d is %v", name, timeOfDay, day, slot)
				}
				if last := timing.LastSlot(slot, loc); !last.Equal(slot) {
					t.Fatalf("%s %s: last slot at %v is %v", name, timeOfDay, slot, last)
				}
				next := timing.NextSlot(slot, loc)
				if last := timing.LastSlot(next.Add(-time.Second), loc); !last.Equal(slot) {
					t.Fatalf("%s %s: last slot before %v is %v, want %v", name, timeOfDay, next, last, slot)
				}
				slot = next
			}
		}
	}
}

// After downtime the latest missed slot is due, once.
func TestDueCatchesUpOneRun(t *testing.T) {
	loc := zone(t, "Europe/Berlin")
	timing := Timing{Frequency: Daily, TimeOfDay: "08:00"}
	saved := at(t, loc, "2026-11-10 10:00")
	none := time.Time{}

	// saved after today's slot: nothing is due until tomorrow's
	if slot, due := timing.Due(at(t, loc, "2026-11-10 23:00"), saved, none, loc); due {
		t.Fatalf("due %v on the day it was saved", slot)
	}
	if slot, due := timing.Due(at(t, loc, "2026-11-11 07:59"), saved, none, loc); due {
		t.Fatalf("due %v before the first slot", slot)
	}
	first, due := timing.Due(at(t, loc, "2026-11-11 08:00"), saved, none, loc)
	if !due || !first.Equal(at(t, loc, "2026-11-11 08:00")) {
		t.Fatalf("first run %v %v", first, due)
	}
	if slot, due := timing.Due(at(t, loc, "2026-11-11 08:01"), saved, first, loc); due {
		t.Fatalf("due %v again after its run", slot)
	}

	// down from the 12th to the 15th: one run, of the 15th's slot
	slot, due := timing.Due(at(t, loc, "2026-11-15 14:00"), saved, first, loc)
	if !due || !slot.Equal(at(t, loc, "2026-11-15 08:00")) {
		t.Fatalf("catch-up %v %v", slot, due)
	}
	from, to := timing.Period(slot, loc)
	if !from.Equal(at(t, loc, "2026-11-14 00:00")) || !to.Equal(at(t, loc, "2026-11-15 00:00")) {
		t.Errorf("catch-up period %v to %v", from, to)
	}
	if slot, due := timing.Due(at(t, loc, "2026-11-15 14:01"), saved, slot, loc); due {
		t.Fatalf("due %v after the catch-up", slot)
	}

	// a monthly schedule that missed the 1st runs for the last full month
	monthly := Timing{Frequency: Monthly, Day: 1, TimeOfDay: "08:00"}
	slot, due = monthly.Due(at(t, loc, "2027-03-04 09:00"), saved, at(t, loc, "2027-01-01 08:00"), loc)
	if !due || !slot.Equal(at(t, loc, "2027-03-01 08:00")) {
		t.Fatalf("monthly catch-up %v %v", slot, due)
	}
	from, to = monthly.Period(slot, loc)
	if !from.Equal(at(t, loc, "2027-02-01 00:00")) || !to.Equal(at(t, loc, "2027-03-01 00:00")) {
		t.Errorf("monthly catch-up period %v to %v", from, to)
	}
}
