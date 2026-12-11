//go:build windows

package discovery

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"
)

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, which syscall does not name.
const soExclusiveAddrUse = ^syscall.SO_REUSEADDR

// TestResponderOnAHeldPort: another socket holds the port for itself
// alone. Windows refuses the responder's bind with 10013, its "access
// denied"; the responder says the port is held and stays off.
func TestResponderOnAHeldPort(t *testing.T) {
	exclusive := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var opErr error
		err := raw.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
		})
		if err != nil {
			return err
		}
		return opErr
	}}
	holder, err := exclusive.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	port := holder.LocalAddr().(*net.UDPAddr).Port
	log := &lines{}
	lan := NewLAN(Settings{DiscoveryPort: float64(port)})
	lan.logf = log.logf
	done := make(chan struct{})
	go func() { defer close(done); lan.Run(context.Background()) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run kept going on a held port")
	}
	if want := fmt.Sprintf("WARN: LAN Discovery: port %d is held by another program or reserved by Windows, service disabled", port); log.String() != want {
		t.Errorf("log %q, want %q", log.String(), want)
	}
}
