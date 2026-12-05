package integrations

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/events"
)

// byType are the events in the queue by type, the last of each.
func byType(t *testing.T, sdb *store.DB) map[Type]Event {
	t.Helper()
	rows, err := sdb.Query(context.Background(), `SELECT body FROM integration_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[Type]Event{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		var ev Event
		if err := json.Unmarshal([]byte(body), &ev); err != nil {
			t.Fatal(err)
		}
		out[ev.Type] = ev
	}
	return out
}

// TestActivityEventsAsTheQueueHoldsThem: what the API and signal servers
// publish about file transfers, alarms, refused sessions and fleet runs
// becomes session.file_transfer, session.alarm, session.refused,
// fleet.task_started and fleet.run_finished with every field.
func TestActivityEventsAsTheQueueHoldsThem(t *testing.T) {
	each(t, func(t *testing.T, sdb *store.DB) {
		ctx := context.Background()
		s := newService(t, sdb, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		for _, ev := range []events.Event{
			{Type: events.EventFileTransfer, Data: map[string]string{"host_id": "111111111", "peer_id": "222222222", "peer_name": "OPS-PC",
				"ip": "198.51.100.7", "direction": "to_device", "path": `C:\Users\ann`, "file_name": "report.xlsx", "file_count": "3", "size": "5120"}},
			{Type: events.EventSessionAlarm, Data: map[string]string{"host_id": "111111111", "peer_id": "", "ip": "203.0.113.9",
				"alarm": "ip_not_allowed", "alarm_type": "0", "details": `{"ip":"203.0.113.9"}`}},
			{Type: events.EventSessionRefused, Data: map[string]string{"target_id": "111111111", "initiator_id": "222222222", "ip": "198.51.100.7",
				"reason": "initiator_feature_off", "feature": "file_transfer", "suppressed": "4"}},
			{Type: events.EventFleetTaskStarted, Data: map[string]string{"task_id": "7", "task": "Disk", "type": "script", "org_id": "org-a",
				"batch": "2", "started_by": "alice", "script_sha256": "abc123", "device_count": "2", "skipped_count": "1"}},
			{Type: events.EventFleetRunFinished, Data: map[string]string{"task_id": "7", "task": "Disk", "type": "script", "org_id": "org-a",
				"batch": "2", "run_id": "41", "device_id": "111111111", "attempt": "1", "status": "failed", "exit_code": "2", "script_sha256": "abc123"}},
		} {
			out, ok := s.translate(ctx, ev)
			if !ok {
				t.Fatalf("%s was not taken", ev.Type)
			}
			s.Emit(ctx, out)
		}
		got := byType(t, sdb)
		check := func(ty Type, device, org, subject string, want map[string]any) {
			t.Helper()
			ev, ok := got[ty]
			if !ok {
				t.Errorf("%s not queued", ty)
				return
			}
			if (device == "") != (ev.Device == nil) || (ev.Device != nil && ev.Device.ID != device) {
				t.Errorf("%s: device %+v, want %q", ty, ev.Device, device)
			}
			if ev.OrganizationID != org || ev.Subject != subject {
				t.Errorf("%s: organization %q, subject %q", ty, ev.OrganizationID, ev.Subject)
			}
			wantData(t, ev, want)
		}
		check(SessionFileTransfer, "111111111", "", "", map[string]any{"from_id": "222222222", "from_name": "OPS-PC", "from_ip": "198.51.100.7",
			"direction": "to_device", "path": `C:\Users\ann`, "file_name": "report.xlsx", "file_count": 3, "size": 5120})
		check(SessionAlarm, "111111111", "", "ip_not_allowed", map[string]any{"alarm": "ip_not_allowed", "from_id": "", "from_ip": "203.0.113.9",
			"details": `{"ip":"203.0.113.9"}`})
		check(SessionRefused, "111111111", "", "initiator_feature_off", map[string]any{"from_id": "222222222", "from_ip": "198.51.100.7",
			"reason": "initiator_feature_off", "feature": "file_transfer", "suppressed": 4})
		check(FleetTaskStarted, "", "org-a", "Disk", map[string]any{"task_id": "7", "task": "Disk", "type": "script", "batch": "2",
			"started_by": "alice", "script_sha256": "abc123", "device_count": 2, "skipped_count": 1})
		check(FleetRunFinished, "111111111", "org-a", "Disk", map[string]any{"task_id": "7", "task": "Disk", "type": "script", "batch": "2",
			"run_id": "41", "attempt": 1, "status": "failed", "exit_code": 2, "script_sha256": "abc123"})

		// a run the device gave no exit code for has none
		out, _ := s.translate(ctx, events.Event{Type: events.EventFleetRunFinished, Data: map[string]string{"run_id": "42", "device_id": "111111111",
			"attempt": "1", "status": "timeout", "exit_code": ""}})
		if _, has := out.Data["exit_code"]; has {
			t.Errorf("a run without an exit code: %v", out.Data)
		}
		// a refusal of a request that named no device still goes out
		if out, ok := s.translate(ctx, events.Event{Type: events.EventSessionRefused, Data: map[string]string{"ip": "192.0.2.1", "reason": "initiator_not_registered"}}); !ok || out.Device != nil {
			t.Errorf("refusal without a device: %v %+v", ok, out)
		}
	})
}
