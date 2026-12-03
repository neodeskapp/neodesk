package alerts

import (
	"context"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alertreading"
	"github.com/neodeskapp/neodesk/neodesk-server/console/jsbind"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// The alert mail gets what the rule saw (measure, value, comparison and
// threshold), so it can say it in the reader's language; the stored
// message stays as it was (#583).
func TestAnAlertMailGetsTheReading(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		addRule(t, db, "cpu_usage", "gte", 80, map[string]any{"notify_emails": "ops@example.org"})
		mailer := &fakeMailer{}
		engine := New(Options{DB: db, Logger: &logLines{}, Mail: mailer})
		if err := engine.EvaluateTelemetry(context.Background(), jsbind.String("dev-1"), Telemetry{
			CPUUsagePercent: jsbind.Number(92.5), MemoryUsedBytes: jsbind.Number(1), MemoryTotalBytes: jsbind.Number(4),
		}); err != nil {
			t.Fatal(err)
		}
		engine.Wait()
		mailer.mu.Lock()
		defer mailer.mu.Unlock()
		if len(mailer.sent) != 1 {
			t.Fatalf("%d mails", len(mailer.sent))
		}
		got := mailer.sent[0].alert
		if got.Reading == nil || *got.Reading != (alertreading.Reading{Metric: "cpu_usage", Op: "gte", Value: 92.5, Threshold: 80}) {
			t.Errorf("reading %+v", got.Reading)
		}
		if got.Message.Str() != "Rule: cpu_usage = 92.5 (gte 80)" {
			t.Errorf("stored message %q", got.Message.Str())
		}
	})
}
