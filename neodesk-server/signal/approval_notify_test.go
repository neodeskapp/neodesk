package signal

import (
	"context"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/events"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
)

// A pending device's retained transport hears of its approval at once, so
// the client registers its key without waiting for its own retry.
func TestApprovalAsksWaitingPeerForItsKey(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeManaged)
	recv, targetAddr := attachTestUDPPair(t, srv)

	srv.handleRegisterPeer(&pb.RegisterPeer{Id: "WAITING1", Serial: 1}, targetAddr)
	readUDPRendezvous(t, recv)
	if got := registerPkResult(srv.processRegisterPk(newRegisterPk("WAITING1"), targetAddr.String())); got != pb.RegisterPkResponse_NOT_DEPLOYED {
		t.Fatalf("pending RegisterPk = %v, want NOT_DEPLOYED", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv.ctx = ctx
	srv.startApprovalListener()
	t.Cleanup(func() { cancel(); srv.wg.Wait() })

	srv.eventBus.Publish(events.Event{
		Type: events.EventDeviceApproved,
		Data: map[string]string{"device_id": "WAITING1"},
	})
	msg := readUDPRendezvous(t, recv).GetRegisterPeerResponse()
	if msg == nil || !msg.RequestPk {
		t.Fatalf("approved peer got %v, want RegisterPeerResponse with request_pk", msg)
	}
}

// A device this pod holds no transport for gets nothing.
func TestApprovalOfUnknownPeerSendsNothing(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeManaged)
	if srv.notifyApproved("NOTHERE1") || srv.notifyApproved("") {
		t.Fatal("notifyApproved sent to a peer this pod does not hold")
	}
}
