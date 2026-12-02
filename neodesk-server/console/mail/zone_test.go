package mail

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/jsbind"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
	"github.com/neodeskapp/neodesk/neodesk-server/serverzone"
)

// An alert and a quiet-hours summary to an address without an account
// give their times in the server's time zone: 11:30 UTC on 14 March is
// 00:30 on 15 March in Auckland.
func TestAlertMailsUseTheServerZone(t *testing.T) {
	auckland, err := time.LoadLocation("Pacific/Auckland")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverzone.Swap(auckland))
	db := storetest.Migrated(t)
	storeConfig(t, db, fullConfig)
	s, transport, _ := newTestService(db, nil, Options{})
	const want = "15 Mar 2026, 00:30 NZDT"

	alert := testAlert
	alert.TriggeredAt = jsbind.String("2026-03-14T11:30:00.000Z")
	if ok, err := s.SendAlertEmail(context.Background(), alert, testRule("other@example.org")); !ok || err != nil {
		t.Fatal(ok, err)
	}
	sum := AlertSummary{RuleName: "Offline", NotifyEmails: "other@example.org",
		Items: []AlertSummaryItem{{DeviceID: "PC1", Severity: "warning", Message: "Offline", TriggeredAt: "2026-03-14T11:30:00Z"}}}
	if ok, err := s.SendAlertSummary(context.Background(), sum); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if len(transport.sends) != 2 {
		t.Fatalf("%d mails, want 2", len(transport.sends))
	}
	for _, sent := range transport.sends {
		if text := sent.mail.Text; text == nil || !strings.Contains(*text, want) {
			t.Errorf("%q does not say %q:\n%v", sent.mail.Subject, want, text)
		}
	}
}
