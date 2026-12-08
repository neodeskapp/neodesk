package api

import (
	"log"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// releaseResponseOnMove ends a block of new sessions and an isolation in
// force on a device that moved to another organization: the new
// organization's admins can't see why it is there, and the old one's can
// no longer lift it. Each release is a response action like a person's,
// with an audit entry that names the move. One that can't be issued (a
// client without the capability) is written to the audit log as such and
// the state stays.
func (s *Server) releaseResponseOnMove(deviceID, from, to string) {
	if from == to {
		return
	}
	st, err := s.db.Response().GetResponseState(deviceID)
	if err != nil || st == nil {
		return
	}
	for _, part := range []struct {
		on   bool
		kind string
	}{{st.Blocked, db.ResponseAllowSessions}, {st.Isolated, db.ResponseRelease}} {
		if !part.on {
			continue
		}
		fields := []string{"action=" + part.kind, "moved_from=" + orgOrNone(from), "moved_to=" + orgOrNone(to)}
		action, err := s.IssueResponse(ResponseRequest{DeviceID: deviceID, Kind: part.kind, By: "the device's move to another organization"})
		if err != nil {
			log.Printf("[response] release of %s on %s after its move: %v", part.kind, deviceID, err)
			s.responseAudit(ResponseAuditEvent{DeviceID: deviceID, Action: "device_response_requested",
				Details: auditLine("Response action "+part.kind+" on "+deviceID+" could not be requested after the device moved to another organization",
					append(fields, "status=failed", "reason="+err.Error())...)})
			continue
		}
		s.responseAudit(ResponseAuditEvent{DeviceID: deviceID, Action: "device_response_requested",
			Details: auditLine("Response action "+part.kind+" on "+deviceID+" requested because the device moved to another organization",
				append(fields, "action_id="+action.ActionID, "status="+action.Status)...)})
		s.publishResponse("requested", deviceID, part.kind, action.ActionID, action.Status, action.Code)
	}
}

func orgOrNone(id string) string {
	if id == "" {
		return "none"
	}
	return id
}
