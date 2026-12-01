// Package testports finds free ports for tests that start a server on
// fixed ports, such as signal and relay, which derive their other ports
// from one setting (signal: -1, +2, +3; relay: +2).
//
// The ports come from below the kernel's ephemeral range. A port checked
// free there stays free until the server listens on it: outgoing
// connections (to PostgreSQL, Valkey, the IP lookup) take their local
// port from the ephemeral range, and one of them could take a port inside
// it between the check and the listen.
package testports

import (
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// lowest is the lowest base port handed out.
const lowest = 10000

var (
	mu   sync.Mutex
	used = map[int]bool{}
)

// Block returns a base port where base+each tcp offset can be listened
// on with TCP and base+each udp offset with UDP, on 127.0.0.1. No other
// call in the test binary gets these ports again, so a server a test left
// running or a client still dialling never reaches the next test's server.
func Block(t testing.TB, tcp, udp []int) int {
	t.Helper()
	lo, hi := Range()
	mu.Lock()
	defer mu.Unlock()
	for range 500 {
		base := lo + mrand.IntN(hi-lo)
		if free(base, tcp, udp) {
			for _, o := range append(append([]int{}, tcp...), udp...) {
				used[base+o] = true
			}
			return base
		}
	}
	t.Fatalf("no free ports between %d and %d", lo, hi)
	return 0
}

// free reports whether the ports of a block at base are free now and not
// handed out before. The caller holds mu.
func free(base int, tcp, udp []int) bool {
	for _, o := range append(append([]int{}, tcp...), udp...) {
		if used[base+o] || base+o < 1 || base+o > 65535 {
			return false
		}
	}
	var open []io.Closer
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for _, o := range tcp {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+o))
		if err != nil {
			return false
		}
		open = append(open, ln)
	}
	for _, o := range udp {
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", base+o))
		if err != nil {
			return false
		}
		open = append(open, pc)
	}
	return true
}

// Range is where Block picks its base ports: from 10000 up to a margin
// below the ephemeral range, which leaves room for the offsets.
func Range() (lo, hi int) {
	return lowest, ephemeralStart() - 10
}

// ephemeralStart is the first port of the kernel's ephemeral range: on
// Linux as configured, elsewhere the IANA range Windows and macOS use.
func ephemeralStart() int {
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if f := strings.Fields(string(b)); len(f) == 2 {
			if n, err := strconv.Atoi(f[0]); err == nil && n > lowest+1000 {
				return n
			}
		}
	}
	return 49152
}
