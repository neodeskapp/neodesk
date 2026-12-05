package integrations

import (
	"context"
	"strconv"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/events"
)

// bridgeBuffer is how many server events may wait for the queue. The
// server's bus drops events for a subscriber that falls behind; the
// bridge only writes a row per event, so a large buffer covers a burst
// (a restart that brings thousands of devices online).
const bridgeBuffer = 8192

// Bridge puts the events of the server's bus (devices online and offline,
// join requests, help requests) into the queue until ctx
// ends. Only events this instance published are taken: in a cluster each
// instance queues its own. A nil bus does nothing.
func (s *Service) Bridge(ctx context.Context, bus *events.Bus) {
	if s == nil || bus == nil {
		return
	}
	sub := bus.SubscribeBuffered("", bridgeBuffer)
	defer bus.Unsubscribe(sub)
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.Ch:
			if !ok {
				return
			}
			if ev.Remote {
				continue
			}
			if out, ok := s.translate(ctx, ev); ok {
				s.Emit(ctx, out)
			}
		}
	}
}

// translate makes an integrations event of a bus event; false for the
// events integrations don't take.
func (s *Service) translate(ctx context.Context, ev events.Event) (Event, bool) {
	d := ev.Data
	device := func(id string) *Device {
		if id == "" {
			return nil
		}
		return &Device{ID: id}
	}
	out := Event{OccurredAt: ev.Timestamp}
	switch ev.Type {
	case events.EventPeerOnline:
		out.Type, out.Device, out.Link = DeviceOnline, device(d["id"]), DeviceLink(d["id"])
	case events.EventPeerOffline:
		out.Type, out.Device, out.Link = DeviceOffline, device(d["id"]), DeviceLink(d["id"])
	case events.EventPeerDeleted:
		out.Type, out.Device = DeviceDeleted, device(d["id"])
		out.Data = map[string]any{"hard": d["hard"] == "true"}
	case events.EventPeerIDChanged:
		out.Type, out.Device, out.Link = DeviceIDChanged, device(d["new_id"]), DeviceLink(d["new_id"])
		out.Data = map[string]any{"old_id": d["old_id"], "new_id": d["new_id"], "source": d["source"]}
	case events.EventEnrollmentPending:
		out.Type, out.Device, out.Link = JoinRequested, device(d["device_id"]), RegistrationsLink()
		out.Data = map[string]any{"ip": d["ip"]}
		out.Subject = d["device_id"]
	case "help_request":
		switch d["status"] {
		case "pending":
			out.Type = HelpRequestOpened
			out.Subject = d["message"]
			out.OrganizationID = d["org_id"]
			out.Data = map[string]any{"id": d["id"], "message": d["message"], "hostname": d["hostname"]}
		case "resolved", "closed", "cancelled":
			out.Type = HelpRequestClosed
			out.Data = map[string]any{"id": d["id"], "status": d["status"], "handled_by": d["handled_by"]}
		default:
			return out, false
		}
		out.Device, out.Link = device(d["device_id"]), HelpRequestsLink()
		out.Key = string(out.Type) + ":" + d["id"]
	case events.EventConnectionStarted, events.EventConnectionEnded:
		// the session feed reads the session's row (sessions.go)
		s.PokeSessions()
		return out, false
	case events.EventFileTransfer:
		out.Type, out.Device, out.Link = SessionFileTransfer, device(d["host_id"]), DeviceLink(d["host_id"])
		out.Data = map[string]any{"from_id": d["peer_id"], "from_name": d["peer_name"], "from_ip": d["ip"],
			"direction": d["direction"], "path": d["path"], "file_name": d["file_name"],
			"file_count": busNumber(d["file_count"]), "size": busNumber(d["size"])}
	case events.EventSessionAlarm:
		out.Type, out.Device, out.Link = SessionAlarm, device(d["host_id"]), DeviceLink(d["host_id"])
		out.Subject = d["alarm"]
		out.Data = map[string]any{"alarm": d["alarm"], "from_id": d["peer_id"], "from_ip": d["ip"], "details": d["details"]}
	case events.EventSessionRefused:
		out.Type, out.Device = SessionRefused, device(d["target_id"])
		if out.Device != nil {
			out.Link = DeviceLink(d["target_id"])
		}
		out.Subject = d["reason"]
		out.Data = map[string]any{"from_id": d["initiator_id"], "from_ip": d["ip"], "reason": d["reason"],
			"feature": d["feature"], "suppressed": busNumber(d["suppressed"])}
		return out, true
	case events.EventFleetTaskStarted:
		out.Type, out.Subject, out.OrganizationID, out.Link = FleetTaskStarted, d["task"], d["org_id"], FleetLink()
		out.Data = map[string]any{"task_id": d["task_id"], "task": d["task"], "type": d["type"], "batch": d["batch"],
			"started_by": d["started_by"], "script_sha256": d["script_sha256"],
			"device_count": busNumber(d["device_count"]), "skipped_count": busNumber(d["skipped_count"])}
		out.Key = "fleet.task_started:" + d["task_id"] + ":" + d["batch"]
		return out, true
	case events.EventFleetRunFinished:
		out.Type, out.Device, out.Subject, out.OrganizationID, out.Link = FleetRunFinished, device(d["device_id"]), d["task"], d["org_id"], FleetLink()
		data := map[string]any{"task_id": d["task_id"], "task": d["task"], "type": d["type"], "batch": d["batch"],
			"run_id": d["run_id"], "attempt": busNumber(d["attempt"]), "status": d["status"], "script_sha256": d["script_sha256"]}
		if d["exit_code"] != "" {
			data["exit_code"] = busNumber(d["exit_code"])
		}
		out.Data = data
		out.Key = "fleet.run_finished:" + d["run_id"] + ":" + d["attempt"]
	case events.EventWorkflowAlert, events.EventWorkflowMessage:
		out.Type = WorkflowMessage
		if ev.Type == events.EventWorkflowAlert {
			out.Type = WorkflowAlert
		}
		out.Subject, out.OrganizationID, out.Link = d["workflow"], d["org_id"], WorkflowsLink()
		data := map[string]any{"workflow_id": d["workflow_id"], "workflow": d["workflow"], "step": d["step"],
			"message": d["message"], "devices": d["devices"], "started_by": d["started_by"], "channels": []string{}}
		if out.Type == WorkflowAlert {
			data["severity"] = d["severity"]
		}
		if d["channels"] != "" {
			data["channels"] = strings.Split(d["channels"], ",")
		}
		out.Data = data
		return out, true
	default:
		return out, false
	}
	if out.Device == nil && out.Type != HelpRequestOpened && out.Type != HelpRequestClosed {
		return out, false
	}
	return out, true
}

// busNumber is a count or code the bus carries as text, as a number; 0 for
// text that is none.
func busNumber(text string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	return n
}
