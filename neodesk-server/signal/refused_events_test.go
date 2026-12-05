package signal

import (
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/events"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
)

// refusals collects the session_refused events of a server's bus.
func refusals(t *testing.T, srv *Server) func() []map[string]string {
	t.Helper()
	sub := srv.EventBus().SubscribeBuffered("", 64)
	t.Cleanup(func() { srv.EventBus().Unsubscribe(sub) })
	return func() []map[string]string {
		var out []map[string]string
		deadline := time.After(300 * time.Millisecond)
		for {
			select {
			case ev := <-sub.Ch:
				if ev.Type == events.EventSessionRefused {
					out = append(out, ev.Data)
				}
			case <-deadline:
				return out
			}
		}
	}
}

// TestRefusedSessionsReachTheBus: a session the server refuses, because
// the initiator isn't known or the relay isn't granted, goes to the bus
// with the controller's address and the reason, once per address and
// reason in a window.
func TestRefusedSessionsReachTheBus(t *testing.T) {
	srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
	got := refusals(t, srv)
	addDeviceContract(t, database, "BILLTGT01")
	srv.SetBillingService(refusingBilling(database))
	putOnlinePeer(srv, "BILLTGT01", "198.51.100.61", 52000, peer.ConnUDP)
	putOnlinePeer(srv, "BILLINI01", "203.0.113.61", 41000, peer.ConnTCP)
	for i := 0; i < 2; i++ {
		resp := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: "BILLTGT01", Uuid: "refused-relay"}, udpAddr("203.0.113.61", 41000), peer.ConnTCP)
		if rr := resp.GetRelayResponse(); rr == nil || rr.RefuseReason != "Billing suspended" {
			t.Fatalf("relay request %d: %+v", i, resp)
		}
	}
	// an address no device registered from
	srv.handlePunchHoleRequestTCPWithHint(&pb.PunchHoleRequest{Id: "BILLTGT01"}, udpAddr("192.0.2.44", 40000), peer.ConnTCP)

	list := got()
	if len(list) != 2 {
		t.Fatalf("refusals on the bus: %v, want one for the billing (twice) and one for the stranger", list)
	}
	want := map[string]string{"target_id": "BILLTGT01", "initiator_id": "BILLINI01", "ip": "203.0.113.61",
		"reason": "billing_suspended", "feature": "", "suppressed": "0"}
	for k, v := range want {
		if list[0][k] != v {
			t.Errorf("billing refusal: %s is %q, want %q (%v)", k, list[0][k], v, list[0])
		}
	}
	if len(list[0]) != len(want) {
		t.Errorf("billing refusal: %v", list[0])
	}
	stranger := list[1]
	if stranger["ip"] != "192.0.2.44" || stranger["target_id"] != "BILLTGT01" || stranger["initiator_id"] != "" ||
		stranger["reason"] == "" || stranger["suppressed"] != "0" {
		t.Errorf("refusal of the stranger: %v", stranger)
	}
}
