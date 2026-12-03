package recordings

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"testing"
	"time"
)

// appWebMStart is the start of a file as the NeoDesk app's muxer
// (libwebm) writes it: a segment of known size, a SeekHead, and Info with
// the time of the last frame as a 4-byte Duration.
func appWebMStart(lastFrameMS float32) []byte {
	header := ebml([]byte{0x1A, 0x45, 0xDF, 0xA3}, ebml([]byte{0x42, 0x82}, []byte("webm")))
	duration := make([]byte, 4)
	binary.BigEndian.PutUint32(duration, math.Float32bits(lastFrameMS))
	seek := ebml([]byte{0x11, 0x4D, 0x9B, 0x74}, []byte{1, 2, 3, 4})
	info := ebml([]byte{0x15, 0x49, 0xA9, 0x66},
		ebml([]byte{0x2A, 0xD7, 0xB1}, []byte{0x0F, 0x42, 0x40}),
		append([]byte{0x44, 0x89, 0x84}, duration...),
		ebml([]byte{0x4D, 0x80}, []byte("libwebm")))
	tracks := ebml([]byte{0x16, 0x54, 0xAE, 0x6B}, []byte{1, 2, 3})
	cluster := ebml([]byte{0x1F, 0x43, 0xB6, 0x75}, []byte{9, 9, 9})
	body := bytes.Join([][]byte{seek, info, tracks, cluster}, nil)
	return append(header, ebml([]byte{0x18, 0x53, 0x80, 0x67}, body)...)
}

func appDuration(t *testing.T, file []byte) float32 {
	t.Helper()
	i := bytes.Index(file, []byte{0x44, 0x89, 0x84})
	if i < 0 {
		t.Fatal("no 4-byte Duration in the file")
	}
	return math.Float32frombits(binary.BigEndian.Uint32(file[i+3 : i+7]))
}

// TestFinishStretchesTheAppsWebMToTheSession: the app writes the time of
// its last frame as the video's length, so a picture that stood still at
// the end made the video shorter than the session the list shows (lab:
// 36.9 s of 66 s). When the app's recording ends, its header gets the
// recording's length; a longer one, or a header the patch doesn't know,
// stays (#665).
func TestFinishStretchesTheAppsWebMToTheSession(t *testing.T) {
	if out, ok := webmStretchedDuration(appWebMStart(70000), 66170); ok || out != nil {
		t.Fatal("a longer Duration was shortened")
	}
	if _, ok := webmStretchedDuration(mediaRecorderStart(false), 66170); ok {
		t.Fatal("a header without Duration was patched")
	}
	each(t, func(t *testing.T, s *Service, c *clock, dir string) {
		ctx := context.Background()
		r := begin(t, s, Start{DeviceID: "525129550", Kind: KindClient, Source: "client", Format: "webm"})
		file := appWebMStart(36900)
		if _, err := s.AddPiece(ctx, r, 0, file, 0); err != nil {
			t.Fatal(err)
		}
		c.add(66170 * time.Millisecond)
		head := appWebMStart(36900)
		if err := s.SetHead(ctx, r, head, int64(len(head))); err != nil {
			t.Fatal(err)
		}
		done, err := s.Finish(ctx, r, StateFinished, "closed", 0)
		if err != nil {
			t.Fatal(err)
		}
		if done.DurationMS != 66170 {
			t.Fatalf("length %d", done.DurationMS)
		}
		got := readAll(t, s, r.ID)
		if d := appDuration(t, got); d != 66170 {
			t.Errorf("the video's Duration is %v, want 66170", d)
		}
		if len(got) != len(file) || !bytes.Contains(got, []byte("libwebm")) {
			t.Errorf("the patch changed the file's length or lost bytes: %d of %d", len(got), len(file))
		}
	})
}
