package serverkey

import (
	"fmt"
	"testing"
	"time"
)

const key = "pVnHZp3YQ0DvjqKpwkoh1iLiYcNh2e6xcV3UYp1yGpQ="

func TestTheCheckRefusesOtherKeysOnlyWhileOn(t *testing.T) {
	on := false
	c := New(key, func() bool { return on })
	for _, k := range []string{"", "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=", key + "x"} {
		if c.Refuse(k) {
			t.Errorf("off: %q refused", k)
		}
		on = true
		if !c.Refuse(k) {
			t.Errorf("on: %q accepted", k)
		}
		on = false
	}
	on = true
	if c.Refuse(key) || c.Refuse(" "+key+"\n") {
		t.Error("the server's key is refused")
	}
	// Without a server key, or without a check, nothing is refused
	if New("", func() bool { return true }).Refuse("") || (*Check)(nil).Refuse("") {
		t.Error("a check without a key refuses")
	}
}

// Recent counts each device once over the last week, from the server's
// start while that is less than a week ago, and forgets older ones.
func TestRecentCountsDevicesOfTheLastWeek(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	started := now
	c := newCheck(key, func() bool { return false }, func() time.Time { return now })
	c.Note("PC1")
	c.Note("PC1")
	c.Note("")
	now = now.Add(24 * time.Hour)
	c.Note("PC2")
	if n, since := c.Recent(); n != 2 || !since.Equal(started) {
		t.Fatalf("Recent = %d since %v, want 2 since the start", n, since)
	}
	now = now.Add(Window - time.Hour)
	if n, since := c.Recent(); n != 1 || !since.Equal(now.Add(-Window)) {
		t.Fatalf("a week on: %d since %v, want PC2 alone since a week ago", n, since)
	}
}

func TestNoteKeepsAtMostMaxDevices(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	c := newCheck(key, nil, func() time.Time { return now })
	for i := range maxDevices + 10 {
		now = now.Add(time.Second)
		c.Note(fmt.Sprintf("PC%d", i))
	}
	if n, _ := c.Recent(); n != maxDevices {
		t.Fatalf("remembered %d devices, want %d", n, maxDevices)
	}
	if _, ok := c.seen["PC0"]; ok {
		t.Error("the oldest device is still there")
	}
}
