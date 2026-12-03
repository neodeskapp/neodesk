package mail

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/brandmail"
)

// The summary of quiet hours is one mail listing every alert, up to 50,
// with the rest counted.
func TestAlertSummaryMailListsTheAlerts(t *testing.T) {
	w := (&Service{}).words()
	sum := AlertSummary{RuleName: "Offline", NotifyEmails: "ops@example.org"}
	for i := 0; i < 52; i++ {
		sum.Items = append(sum.Items, AlertSummaryItem{DeviceID: "PC" + strconv.Itoa(i), Severity: "warning", Message: "Offline: offline_duration = 900", TriggeredAt: "2026-12-01T23:00:00Z"})
	}
	m := alertSummaryMail(sum, w, AlertFacts{Server: "Fernhill", Base: "https://desk.example.org", Reader: brandmail.In(time.UTC)})
	if m.Subject != "Fernhill: 52 alerts of Offline in its quiet hours" {
		t.Errorf("subject %q", m.Subject)
	}
	if len(m.Details) != 51 || !strings.Contains(m.Details[0], "PC0 (Warning): Offline") || m.Details[50] != "And 2 more. The console lists them all." {
		t.Errorf("details %d, first %q, last %q", len(m.Details), m.Details[0], m.Details[len(m.Details)-1])
	}
	if m.Link != "https://desk.example.org/automation?tab=alerts" {
		t.Errorf("link %q", m.Link)
	}
}

// The counts of a summary are written as the reader's language writes
// numbers: 1.302 in German.
func TestAlertSummaryMailCountsInTheReadersNumbers(t *testing.T) {
	w := (&Service{}).words()
	w.lang = "de"
	sum := AlertSummary{RuleName: "Offline", NotifyEmails: "ops@example.org"}
	for i := 0; i < 1302; i++ {
		sum.Items = append(sum.Items, AlertSummaryItem{DeviceID: "PC", Severity: "warning", Message: "Offline", TriggeredAt: "2026-12-01T23:00:00Z"})
	}
	m := alertSummaryMail(sum, w, AlertFacts{Server: "Fernhill", Reader: brandmail.In(time.UTC)})
	if !strings.Contains(m.Subject, "1.302") || !strings.Contains(m.Details[len(m.Details)-1], "1.252") {
		t.Errorf("subject %q, last line %q", m.Subject, m.Details[len(m.Details)-1])
	}
}
