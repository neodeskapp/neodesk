package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/crypto"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	pb "github.com/neodeskapp/neodesk/neodesk-server/proto"
	sigServer "github.com/neodeskapp/neodesk/neodesk-server/signal"
)

// freeSignalPort is a signal port whose NAT port (one below) and WebSocket
// port (two above) are free on 127.0.0.1 too.
func freeSignalPort(t *testing.T) int {
	t.Helper()
	for range 50 {
		var b [2]byte
		_, _ = rand.Read(b[:])
		base := 30000 + (int(b[0])<<8|int(b[1]))%20000
		ok := true
		for p := base - 1; p <= base+3 && ok; p++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				ok = false
				continue
			}
			ln.Close()
			u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
			if err != nil {
				ok = false
				continue
			}
			u.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free port block")
	return 0
}

// registerOverUDP registers id with the signal server at port as a stock
// RustDesk client does and returns the RegisterPk result.
func registerOverUDP(t *testing.T, port int, id string, uuid, pk []byte) pb.RegisterPkResponse_Result {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	send := func(msg *pb.RendezvousMessage) {
		b, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteToUDP(b, to); err != nil {
			t.Fatal(err)
		}
	}
	await := func(match func(*pb.RendezvousMessage) bool) *pb.RendezvousMessage {
		deadline := time.Now().Add(5 * time.Second)
		buf := make([]byte, 65535)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			msg := &pb.RendezvousMessage{}
			if proto.Unmarshal(buf[:n], msg) == nil && match(msg) {
				return msg
			}
		}
		t.Fatalf("%s got no answer", id)
		return nil
	}
	send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{RegisterPeer: &pb.RegisterPeer{Id: id, Serial: 1}}})
	await(func(m *pb.RendezvousMessage) bool { return m.GetRegisterPeerResponse() != nil })
	send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{RegisterPk: &pb.RegisterPk{Id: id, Uuid: uuid, Pk: pk}}})
	return await(func(m *pb.RendezvousMessage) bool { return m.GetRegisterPkResponse() != nil }).GetRegisterPkResponse().GetResult()
}

// startSignalAfterUpgrade starts a signal server on database with the
// enrollment mode a start without ENROLLMENT_MODE resolves.
func startSignalAfterUpgrade(t *testing.T, database db.Database, keyExisted bool) (*config.Config, int) {
	t.Helper()
	t.Setenv("ENROLLMENT_MODE", "")
	t.Setenv("ENROLLMENT_MODE_ENV_OVERRIDE", "")
	cfg := config.DefaultConfig()
	cfg.LoadEnv()
	if _, err := startEnrollmentMode(cfg, database, keyExisted); err != nil {
		t.Fatal(err)
	}
	cfg.SignalPort = freeSignalPort(t)
	cfg.RelayPort = cfg.SignalPort + 1
	cfg.RelayServers = fmt.Sprintf("127.0.0.1:%d", cfg.RelayPort)
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sig := sigServer.New(cfg, kp, database)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := sig.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sig.Stop)
	return cfg, cfg.SignalPort
}

// After the upgrade an install that ran open still takes its known
// devices and new ones, as it did before.
func TestUpgradedOpenInstallStillAcceptsRegistrations(t *testing.T) {
	database, _ := openMigratedSQLite(t)
	ranBefore(t, database)
	cfg, port := startSignalAfterUpgrade(t, database, true)
	if cfg.EnrollmentMode != config.EnrollmentModeOpen {
		t.Fatalf("mode %q, want open", cfg.EnrollmentMode)
	}
	if got := registerOverUDP(t, port, "OLDDEV1", []byte("uuid"), []byte("old-device-key-0123456789abcdef!")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("known device: RegisterPk = %v, want OK", got)
	}
	if got := registerOverUDP(t, port, "NEWDEV1", []byte("uuid-new"), bytes.Repeat([]byte{0x42}, 32)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("new device: RegisterPk = %v, want OK", got)
	}
}

// A fresh install queues a new device for approval instead of taking it.
func TestFreshInstallQueuesNewDevices(t *testing.T) {
	database, _ := openMigratedSQLite(t)
	_, port := startSignalAfterUpgrade(t, database, false)
	if got := registerOverUDP(t, port, "NEWDEV2", []byte("uuid-new"), bytes.Repeat([]byte{0x42}, 32)); got != pb.RegisterPkResponse_NOT_DEPLOYED {
		t.Fatalf("new device on a fresh install: RegisterPk = %v, want NOT_DEPLOYED", got)
	}
	if pending, _ := database.GetConfig("pending_device_NEWDEV2"); pending == "" {
		t.Fatal("the new device is not waiting for approval")
	}
}
