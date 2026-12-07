package signal

import (
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
)

// setBlocked writes the device's response state as the API's block and
// allow do.
func setBlocked(t *testing.T, database db.Database, id string, blocked bool) {
	t.Helper()
	store := database.Response()
	st, err := store.GetResponseState(id)
	if err != nil {
		t.Fatal(err)
	}
	prev := int64(0)
	if st == nil {
		st = &db.ResponseState{DeviceID: id}
	} else {
		prev = st.Revision
	}
	st.Blocked, st.Revision = blocked, prev+1
	if err := store.SaveResponseState(st, prev); err != nil {
		t.Fatal(err)
	}
}

// A session to a device whose new sessions are blocked is refused on the
// broker path (punch hole) and the relay path (no relay ticket), over TCP
// and WebSocket, and allowed again after the block is lifted.
func TestBlockedDeviceGetsNoNewSession(t *testing.T) {
	srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
	srv.cfg.P2PFirst = false
	putOnlinePeer(srv, "BLOCKTGT1", "198.51.100.71", 52000, peer.ConnUDP)
	putOnlinePeer(srv, "BLOCKINI1", "203.0.113.71", 41000, peer.ConnTCP)
	from := udpAddr("203.0.113.71", 41000)

	relay := func(uuid string, hint peer.ConnType) *pb.RelayResponse {
		t.Helper()
		rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: "BLOCKTGT1", Uuid: uuid}, from, hint).GetRelayResponse()
		if rr == nil {
			t.Fatal("no RelayResponse")
		}
		return rr
	}
	punch := func(hint peer.ConnType) *pb.PunchHoleResponse {
		t.Helper()
		return srv.handlePunchHoleRequestTCPWithHint(&pb.PunchHoleRequest{Id: "BLOCKTGT1"}, from, hint).GetPunchHoleResponse()
	}

	setBlocked(t, database, "BLOCKTGT1", true)
	for _, hint := range []peer.ConnType{peer.ConnTCP, peer.ConnWS} {
		if rr := relay("blocked-relay-"+hint.String(), hint); rr.RefuseReason != refuseDeviceBlocked {
			t.Fatalf("relay over %s to a blocked device: %+v", hint, rr)
		}
		if phr := punch(hint); phr == nil || phr.Failure != pb.PunchHoleResponse_OFFLINE {
			t.Fatalf("punch hole over %s to a blocked device: %+v", hint, phr)
		}
	}
	if srv.admitSession(nil, "blocked-ticket", "BLOCKINI1", "BLOCKTGT1", 0, "") != refuseDeviceBlocked {
		t.Fatal("a relay ticket was issued for a blocked device")
	}

	setBlocked(t, database, "BLOCKTGT1", false)
	if rr := relay("allowed-relay", peer.ConnTCP); rr.RefuseReason != "" || rr.Uuid == "" {
		t.Fatalf("relay after the block was lifted: %+v", rr)
	}
	if phr := punch(peer.ConnTCP); phr != nil && phr.Failure == pb.PunchHoleResponse_OFFLINE {
		t.Fatalf("punch hole after the block was lifted: %+v", phr)
	}
}
