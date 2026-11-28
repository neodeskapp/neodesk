package signal

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/neodeskapp/neodesk/neodesk-server/config"
	cryptopkg "github.com/neodeskapp/neodesk/neodesk-server/crypto"
	"github.com/neodeskapp/neodesk/neodesk-server/peer"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
	"github.com/neodeskapp/neodesk/neodesk-server/relay"
	"google.golang.org/protobuf/proto"
)

// liveHash claims both sides of uuid and returns its live caller secret
// hash.
func liveHash(t *testing.T, relayUUID string) relay.LivePair {
	t.Helper()
	if !relay.ClaimRelayPair(relayUUID) || !relay.ClaimRelayPair(relayUUID) {
		t.Fatal("both sides claim the ticket")
	}
	pair, ok := relay.New(nil).Live(relayUUID)
	if !ok {
		t.Fatal("the session is not live")
	}
	return pair
}

// TestTheCallerSecretGoesOnlyToTheInitiatorOverASecureChannel: a relay
// ticket that names an account carries the hash of a one-time secret, and
// the initiator gets the secret in its RelayResponse only when it asked on
// a secure TCP connection or through the console's bridge; a plain TCP
// client gets none, so its session can't be vouched for (security review).
func TestTheCallerSecretGoesOnlyToTheInitiatorOverASecureChannel(t *testing.T) {
	for _, c := range []struct {
		name   string
		pc     *tcpPunchConn
		secret bool
	}{
		{"secure TCP", &tcpPunchConn{secure: &cryptopkg.SecureTCPConn{}}, true},
		{"the console's bridge", &tcpPunchConn{panel: true}, true},
		{"plain TCP", &tcpPunchConn{}, false},
		{"no registered connection", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
			srv.cfg.P2PFirst = false
			_, targetAddr := attachTestUDPPair(t, srv)
			putOnlinePeer(srv, "SECRTGT01", targetAddr.IP.String(), targetAddr.Port, peer.ConnUDP)
			_, token := signedInController(t, database, "secret-"+uuid.NewString()[:8])
			initiator := udpAddr("203.0.113.80", 52000)
			if c.pc != nil {
				c.pc.createdAt = time.Now()
				srv.tcpPunchConns.Store(normalizeAddrKey(initiator.String()), c.pc)
			}
			relayUUID := "secret-" + uuid.NewString()
			resp := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: "SECRTGT01", Uuid: relayUUID, Token: token}, initiator, peer.ConnTCP)
			rr := resp.GetRelayResponse()
			if rr == nil || rr.GetRefuseReason() != "" {
				t.Fatalf("relay answer %v", resp)
			}
			got := callerSecretOf(rr)
			pair := liveHash(t, relayUUID)
			if pair.CallerSecretHash == "" || pair.Account == 0 {
				t.Fatalf("the ticket names account %d with hash %q, want both", pair.Account, pair.CallerSecretHash)
			}
			if c.secret {
				if got == "" || relay.CallerSecretHash(got) != pair.CallerSecretHash {
					t.Fatalf("secret %q does not match the ticket's hash", got)
				}
				// It survives the wire: the field is in the encoded answer
				raw, _ := proto.Marshal(resp)
				var back pb.RendezvousMessage
				if err := proto.Unmarshal(raw, &back); err != nil || callerSecretOf(back.GetRelayResponse()) != got {
					t.Fatalf("the secret did not survive encoding: %v", err)
				}
			} else if got != "" {
				t.Fatalf("a %s got the secret", c.name)
			}
		})
	}
}

// TestAnAnonymousTicketHasNoSecret: a ticket without an account gets no
// secret and no hash; one with an account gets both, matching.
func TestAnAnonymousTicketHasNoSecret(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	anon := "anon-" + uuid.NewString()
	if adm := srv.admitSessionErr(nil, anon, "ANONINIT1", "SECRTGT02", 0, ""); adm.reason != "" || adm.secret != "" {
		t.Fatalf("anonymous admission %+v", adm)
	}
	if pair := liveHash(t, anon); pair.CallerSecretHash != "" {
		t.Fatalf("an anonymous ticket has hash %q", pair.CallerSecretHash)
	}
	named := "named-" + uuid.NewString()
	adm := srv.admitSessionErr(nil, named, "ANONINIT1", "SECRTGT02", 7, "")
	if adm.reason != "" || adm.secret == "" {
		t.Fatalf("admission with an account %+v", adm)
	}
	if pair := liveHash(t, named); pair.CallerSecretHash != relay.CallerSecretHash(adm.secret) {
		t.Fatalf("hash %q does not match the secret", pair.CallerSecretHash)
	}
}

// TestTheDevicesRelayResponseCarriesNoSecretOfItsOwn: the secret in a
// device's RelayResponse never reaches the initiator. Signal clears it and
// puts in the one it minted for the ticket, and only for an initiator on a
// secure channel.
func TestTheDevicesRelayResponseCarriesNoSecretOfItsOwn(t *testing.T) {
	for _, secure := range []bool{true, false} {
		srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
		initiatorAddr := udpAddr("127.0.0.1", 52010)
		targetAddr := udpAddr("198.51.100.120", 58100)
		putOnlinePeer(srv, "SECRTGT03", targetAddr.IP.String(), targetAddr.Port, peer.ConnTCP)
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close(); server.Close() })
		got := make(chan *pb.RendezvousMessage, 1)
		go func() {
			buf := make([]byte, 64*1024)
			n, err := client.Read(buf)
			if err != nil {
				return
			}
			var msg pb.RendezvousMessage
			if proto.Unmarshal(buf[:n], &msg) != nil {
				// A framed message: try again after the length prefix
				for skip := 1; skip <= 4 && skip < n; skip++ {
					if proto.Unmarshal(buf[skip:n], &msg) == nil && msg.GetRelayResponse() != nil {
						break
					}
				}
			}
			got <- &msg
		}()
		pc := &tcpPunchConn{conn: server, panel: secure, createdAt: time.Now()}
		srv.tcpPunchConns.Store(normalizeAddrKey(initiatorAddr.String()), pc)
		srv.storePendingRelayFor("SECRTGT03", initiatorAddr, initiatorAddr, "", panelWebRemoteInitiatorID, 42, "console-42")
		relayUUID := "devsecret-" + uuid.NewString()
		rr := &pb.RelayResponse{SocketAddr: cryptopkg.EncodeAddr(initiatorAddr), Uuid: relayUUID, Union: &pb.RelayResponse_Id{Id: "SECRTGT03"}}
		setCallerSecret(rr, "chosen-by-the-device")
		srv.handleRelayResponseForward(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: rr}}, targetAddr)
		var fwd *pb.RendezvousMessage
		select {
		case fwd = <-got:
		case <-time.After(2 * time.Second):
			t.Fatal("nothing forwarded")
		}
		secret := callerSecretOf(fwd.GetRelayResponse())
		pair := liveHash(t, relayUUID)
		if secret == "chosen-by-the-device" {
			t.Fatal("the device's secret reached the initiator")
		}
		if secure && (secret == "" || relay.CallerSecretHash(secret) != pair.CallerSecretHash) {
			t.Fatalf("secure initiator: secret %q, ticket hash %q", secret, pair.CallerSecretHash)
		}
		if !secure && secret != "" {
			t.Fatal("a plain initiator got the secret")
		}
	}
}

// TestTheSecretNeverGoesOverUDP: a message on its way out over UDP loses
// its secret.
func TestTheSecretNeverGoesOverUDP(t *testing.T) {
	msg := &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: &pb.RelayResponse{Uuid: "u"}}}
	setCallerSecret(msg.GetRelayResponse(), "s3cret")
	if callerSecretOf(msg.GetRelayResponse()) != "s3cret" {
		t.Fatal("set and read back")
	}
	stripCallerSecret(msg)
	if callerSecretOf(msg.GetRelayResponse()) != "" {
		t.Fatal("strip left the secret")
	}
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	recv, addr := attachTestUDPPair(t, srv)
	setCallerSecret(msg.GetRelayResponse(), "s3cret")
	if !srv.sendUDPLocal(msg, addr) {
		t.Fatal("send")
	}
	if back := readUDPRendezvous(t, recv); callerSecretOf(back.GetRelayResponse()) != "" {
		t.Fatal("the secret went out over UDP")
	}
}

// TestAnAdmittedSessionsForwardCarriesNoDeviceSecret: when the session was
// admitted already (the initiator got its secret at RequestRelay), the
// device's RelayResponse is passed on without any secret, also to an
// initiator on the console's bridge.
func TestAnAdmittedSessionsForwardCarriesNoDeviceSecret(t *testing.T) {
	srv, _ := newTestSignalServer(t, config.EnrollmentModeOpen)
	initiatorAddr := udpAddr("127.0.0.1", 52020)
	targetAddr := udpAddr("198.51.100.121", 58101)
	putOnlinePeer(srv, "SECRTGT04", targetAddr.IP.String(), targetAddr.Port, peer.ConnTCP)
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64*1024)
		n, err := client.Read(buf)
		if err == nil {
			got <- buf[:n]
		}
	}()
	srv.tcpPunchConns.Store(normalizeAddrKey(initiatorAddr.String()), &tcpPunchConn{conn: server, panel: true, createdAt: time.Now()})
	relayUUID := "admitted-" + uuid.NewString()
	if adm := srv.admitSessionErr(nil, relayUUID, panelWebRemoteInitiatorID, "SECRTGT04", 42, "console-42"); adm.reason != "" {
		t.Fatalf("admission %+v", adm)
	}
	srv.storePendingRelayFor("SECRTGT04", initiatorAddr, initiatorAddr, relayUUID, panelWebRemoteInitiatorID, 42, "console-42")
	rr := &pb.RelayResponse{SocketAddr: cryptopkg.EncodeAddr(initiatorAddr), Uuid: relayUUID, Union: &pb.RelayResponse_Id{Id: "SECRTGT04"}}
	setCallerSecret(rr, "chosen-by-the-device")
	srv.handleRelayResponseForward(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: rr}}, targetAddr)
	select {
	case raw := <-got:
		if strings.Contains(string(raw), "chosen-by-the-device") {
			t.Fatal("the device's secret reached the initiator")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing forwarded")
	}
}
