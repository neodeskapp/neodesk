package signal

import (
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
)

// The device learns which connection session an attempt belongs to from
// the ControlledContext of the PunchHole, RequestRelay or FetchLocalAddr
// that announces it (conn_audit_ref, db.ConnAuditRef), and names it in its
// first report of the connection. recordConnectionSession notes the
// session of each controller and device before the message goes out.

// sessionRefTTL is how long a noted session is handed to the device: the
// longest an attempt's messages take.
const sessionRefTTL = db.ConnectionSessionDebounce

type sessionRef struct {
	id int64
	at time.Time
}

// sessionRefs holds the session of each device and controller
// ("<device>|<controller>").
var sessionRefs sync.Map

// noteSessionRef notes the session of an attempt of initiatorID to targetID.
func (s *Server) noteSessionRef(targetID, initiatorID string, id int64) {
	if id <= 0 {
		return
	}
	now := time.Now()
	sessionRefs.Store(targetID+"|"+initiatorID, sessionRef{id: id, at: now})
	// drop the old ones now and then
	if id%64 == 0 {
		sessionRefs.Range(func(k, v any) bool {
			if now.Sub(v.(sessionRef).at) > sessionRefTTL {
				sessionRefs.Delete(k)
			}
			return true
		})
	}
}

// controlledContext is the ControlledContext of a message to targetID
// about an attempt of initiatorID: the session's conn_audit_ref, nil when
// none was noted lately.
func (s *Server) controlledContext(targetID, initiatorID string) *pb.ControlledContext {
	v, ok := sessionRefs.Load(targetID + "|" + initiatorID)
	if !ok {
		return nil
	}
	r := v.(sessionRef)
	if time.Since(r.at) > sessionRefTTL {
		return nil
	}
	return &pb.ControlledContext{ConnAuditRef: db.ConnAuditRef(r.id)}
}
