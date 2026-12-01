package testports

import (
	"fmt"
	"net"
	"testing"
)

// The ports of a block stay free while the test connects out, as tests
// do to PostgreSQL and Valkey before their server listens: an outgoing
// connection takes its local port from the ephemeral range, which no
// block reaches into.
func TestABlockStaysFreeWhileTheTestConnectsOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	offsets := []int{-1, 0, 1, 2, 3}
	var bases []int
	for range 20 {
		bases = append(bases, Block(t, offsets, offsets))
	}
	for range 2000 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	for _, base := range bases {
		for _, o := range offsets {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+o))
			if err != nil {
				t.Errorf("port %d of a block was taken meanwhile: %v", base+o, err)
				continue
			}
			l.Close()
		}
	}
}

// Two blocks never share a port, even when the first is not listened on
// yet.
func TestTwoBlocksShareNoPort(t *testing.T) {
	offsets := []int{-1, 0, 1, 2, 3}
	seen := map[int]bool{}
	for range 50 {
		base := Block(t, offsets, nil)
		for _, o := range offsets {
			if seen[base+o] {
				t.Fatalf("port %d handed out twice", base+o)
			}
			seen[base+o] = true
		}
	}
}
