package signal

import (
	"net"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// TestSessionsRecordTheOperatorsAddress: a session the console's web
// client opens records the browser's address its proof named, or none
// when the proof named none, never the console's own address; a session
// of any other client records the address it came from. Each session's
// device hears its conn_audit_ref.
func TestSessionsRecordTheOperatorsAddress(t *testing.T) {
	srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
	console := udpAddr("127.0.0.1", 51857)
	bare := udpAddr("127.0.0.1", 51858)
	srv.panelConns.Store(normalizeAddrKey(console.String()), &panelConn{userID: 42, clientIP: "198.51.100.7"})
	srv.panelConns.Store(normalizeAddrKey(bare.String()), &panelConn{userID: 42})

	srv.recordConnectionSession(console, panelWebRemoteInitiatorID, "TGTADDR01", "", "punch_hole", "", 0)
	srv.recordConnectionSession(bare, panelWebRemoteInitiatorID, "TGTADDR02", "", "punch_hole", "", 0)
	srv.recordConnectionSession(udpAddr("203.0.113.9", 40000), "INIADDR01", "TGTADDR03", "", "punch_hole", "", 1)

	for device, want := range map[string]string{"TGTADDR01": "198.51.100.7", "TGTADDR02": "", "TGTADDR03": "203.0.113.9"} {
		list, err := database.ListPeerConnectionSessions(device, 5)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", device, list, err)
		}
		if got := list[0].PeerIP; got != want || net.ParseIP(got).IsLoopback() {
			t.Errorf("%s: operator address %q, want %q", device, got, want)
		}
		initiator := panelWebRemoteInitiatorID
		if device == "TGTADDR03" {
			initiator = "INIADDR01"
		}
		if cc := srv.controlledContext(device, initiator); cc == nil || cc.ConnAuditRef != db.ConnAuditRef(list[0].ID) {
			t.Errorf("%s: the device hears %+v, want %s", device, cc, db.ConnAuditRef(list[0].ID))
		}
	}
}
