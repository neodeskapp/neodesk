package integrations

import (
	"context"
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
