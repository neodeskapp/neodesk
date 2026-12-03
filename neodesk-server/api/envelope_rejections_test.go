package api

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// captureRejections swaps the package's rejection log for one with a clock
// the test moves and a log it reads.
func captureRejections(t *testing.T) (*[]string, *time.Time) {
	t.Helper()
	lines := []string{}
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	log := newEnvelopeRejections()
	log.now = func() time.Time { return now }
	log.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	old := sealedRejections
	sealedRejections = log
	t.Cleanup(func() { sealedRejections = old })
	return &lines, &now
}

// A Companion that ran from the download first sealed its heartbeats with
// its key up to some number; the installed service took the key over but
// counts again from 1. Each of its heartbeats is a replay to the server
// until the count passes the last number the server took. The log says so
// once, then once per ten minutes with the number left out, and once when
// the heartbeats open again.
func TestARestartedSequenceIsLoggedOnceNotPerHeartbeat(t *testing.T) {
	lines, now := captureRejections(t)
	srv, deviceID, deviceUUID, priv, responsePub, _ := newConnectionModeFixture(t)
	heartbeat := func(seq uint64) bool {
		answer := postHeartbeat(t, srv, deviceID, deviceUUID,
			sealClientHeartbeat(t, srv, deviceID, priv, seq,
				desktopIdentity(deviceID, deviceUUID, "incoming-only"), responsePub))
		_, sealed := answer["neodesk_envelope"]
		return sealed
	}

	// The run from the download
	for seq := uint64(1); seq <= 20; seq++ {
		if !heartbeat(seq) {
			t.Fatalf("heartbeat %d of the first run was rejected", seq)
		}
	}
	if len(*lines) != 0 {
		t.Fatalf("accepted heartbeats logged %q", *lines)
	}

	// The installed service counts from 1 again, one heartbeat per 15 s
	for seq := uint64(1); seq <= 12; seq++ {
		if heartbeat(seq) {
			t.Fatalf("heartbeat %d below the last number was accepted", seq)
		}
		*now = now.Add(15 * time.Second)
	}
	want := []string{
		"[api] NeoDesk heartbeat envelope rejected for " + deviceID + ": telemetry replay rejected",
	}
	if strings.Join(*lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log after 12 rejected heartbeats:\n%s\nwant:\n%s", strings.Join(*lines, "\n"), strings.Join(want, "\n"))
	}

	// Ten minutes after the first line: one line with the number left out
	*now = now.Add(10 * time.Minute)
	if heartbeat(13) {
		t.Fatal("heartbeat 13 was accepted")
	}
	want = append(want, "[api] NeoDesk heartbeat envelope rejected for "+deviceID+
		": telemetry replay rejected (11 more rejected since the last line)")
	if strings.Join(*lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log ten minutes on:\n%s\nwant:\n%s", strings.Join(*lines, "\n"), strings.Join(want, "\n"))
	}

	// The count passes the last number: the heartbeats open again
	for seq := uint64(14); seq <= 21; seq++ {
		heartbeat(seq)
	}
	want = append(want, "[api] NeoDesk heartbeat envelopes of "+deviceID+" open again after 20 rejected")
	if strings.Join(*lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log once the count passed:\n%s\nwant:\n%s", strings.Join(*lines, "\n"), strings.Join(want, "\n"))
	}
}

// Each device and each kind of envelope has a count of its own, so one
// device that is rejected all the time hides nobody else's first line.
func TestRejectionsAreCountedPerDeviceAndKind(t *testing.T) {
	log := newEnvelopeRejections()
	lines := 0
	log.logf = func(string, ...any) { lines++ }
	reason := fmt.Errorf("telemetry signature verification failed")
	for i := 0; i < 5; i++ {
		log.rejected("NeoDesk heartbeat", "111111111", reason)
	}
	log.rejected("NeoDesk heartbeat", "222222222", reason)
	log.rejected("secure HTTP", "111111111", reason)
	if lines != 3 {
		t.Fatalf("logged %d lines, want 3: one per device and kind", lines)
	}
	// An envelope that opens without an earlier rejection logs nothing
	log.opened("telemetry", "111111111")
	if lines != 3 {
		t.Fatalf("an envelope that opened logged a line")
	}
}

// A server that sees many devices rejected keeps only the recent ones.
func TestOldRejectionsAreDroppedOnceManyAreCounted(t *testing.T) {
	log := newEnvelopeRejections()
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	log.now = func() time.Time { return now }
	log.logf = func(string, ...any) {}
	reason := fmt.Errorf("telemetry replay rejected")
	for i := 0; i < envelopeRejectionsKept; i++ {
		log.rejected("NeoDesk heartbeat", fmt.Sprintf("%09d", i), reason)
	}
	now = now.Add(envelopeRejectionLogEvery)
	log.rejected("NeoDesk heartbeat", "999999999", reason)
	if len(log.devices) != 1 {
		t.Fatalf("%d devices kept, want only the new one", len(log.devices))
	}
}
