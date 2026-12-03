package recordings

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestSweepDropsTheComputersEmptyCopyOfABrowserSession: under "always" the
// Companion starts its own recording of a browser session and sends
// nothing. Once the session has ended, the sweep deletes that empty
// recording where the browser recorded the session, ends it as broken off
// where nobody did, and leaves one whose session is still open (#664).
func TestSweepDropsTheComputersEmptyCopyOfABrowserSession(t *testing.T) {
	each(t, func(t *testing.T, s *Service, c *clock, dir string) {
		ctx := context.Background()
		if _, err := s.db.Exec(ctx, `CREATE TABLE IF NOT EXISTS peer_connection_sessions (id BIGINT PRIMARY KEY, host_id TEXT NOT NULL,
			peer_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '', ended_at TEXT)`); err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			id    int64
			ended any
		}{{300, "2026-11-29 09:00:20"}, {301, "2026-11-29 09:00:30"}, {302, nil}} {
			if _, err := s.db.Exec(ctx, `INSERT INTO peer_connection_sessions (id, host_id, peer_id, username, ended_at) VALUES (?, '525129550', 'panel-web-remote', 'web_remote', ?)`, row.id, row.ended); err != nil {
				t.Fatal(err)
			}
		}
		web, other, open := int64(300), int64(301), int64(302)
		browser := begin(t, s, Start{DeviceID: "525129550", Username: "lab_op", Kind: KindScreen, Format: "webm"})
		dup := begin(t, s, Start{DeviceID: "525129550", Username: "web_remote", Kind: KindClient, Source: "client", Format: "webm", SessionID: &web})
		c.add(10 * time.Minute)
		alone := begin(t, s, Start{DeviceID: "123456789", Kind: KindClient, Source: "client", Format: "webm", SessionID: &other})
		running := begin(t, s, Start{DeviceID: "123456789", Kind: KindClient, Source: "client", Format: "webm", SessionID: &open})
		if _, err := s.Finish(ctx, browser, StateFinished, "stopped", 0); err != nil {
			t.Fatal(err)
		}
		c.add(3 * time.Minute)
		res, err := s.Sweep(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Duplicates) != 1 || res.Duplicates[0].ID != dup.ID {
			t.Errorf("duplicates %+v, want %s", res.Duplicates, dup.ID)
		}
		if _, err := s.Get(ctx, dup.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("the empty copy is still there: %v", err)
		}
		if len(res.Interrupted) != 1 || res.Interrupted[0].ID != alone.ID || res.Interrupted[0].State != StateInterrupted {
			t.Errorf("interrupted %+v, want %s", res.Interrupted, alone.ID)
		}
		if cur, err := s.Get(ctx, running.ID); err != nil || cur.State != StateRecording {
			t.Errorf("the recording of the open session: %+v %v", cur, err)
		}
		if cur, err := s.Get(ctx, browser.ID); err != nil || cur.State != StateFinished {
			t.Errorf("the browser's recording: %+v %v", cur, err)
		}
	})
}
