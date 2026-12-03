package cdap

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestQualityReportNamesItsUnits: the browser's quality report gives the
// bandwidth in bits per second and the dropped frames in percent, and the
// adjustment sent to the device caps the bandwidth in bits per second.
func TestQualityReportNamesItsUnits(t *testing.T) {
	var report QualityReportPayload
	// 50 KiB/s and 15 % of the frames dropped
	if err := json.Unmarshal([]byte(`{"session_id":"s","bandwidth_bps":409600,"latency_ms":20,"frame_loss_percent":15,"fps":20}`), &report); err != nil {
		t.Fatal(err)
	}
	adjust := computeQualityAdjustment(&report)
	if adjust == nil {
		t.Fatalf("no adjustment for %+v", report)
	}
	if adjust.Quality != 30 || adjust.FPS != 10 {
		t.Errorf("adjustment %+v, want quality 30 and 10 fps", adjust)
	}
	raw, _ := json.Marshal(adjust)
	if !strings.Contains(string(raw), `"max_bps":327680`) {
		t.Errorf("adjustment %s, want the cap of 80 %% of 409600 bits per second as max_bps", raw)
	}

	// 5 % dropped and 1 MiB/s: nothing to change
	report = QualityReportPayload{BandwidthBps: 8 << 20, FrameLossPercent: 5, LatencyMS: 20}
	if adjust := computeQualityAdjustment(&report); adjust != nil {
		t.Errorf("adjustment %+v for a good connection", adjust)
	}
}
