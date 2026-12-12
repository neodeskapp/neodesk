package binderr

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
)

// bindError is a listen error the way package net wraps the system's.
func bindError(errno syscall.Errno) error {
	return &net.OpError{Op: "listen", Net: "udp4", Err: os.NewSyscallError("bind", errno)}
}

// TestReasons tells the reasons apart, with the numbers Windows gives:
// 10048 for a taken port, and 10013 (its "access denied") for a port
// another program holds for itself alone, which is no rights problem.
func TestReasons(t *testing.T) {
	cases := []struct {
		name                       string
		err                        error
		inUse, denied, held, taken bool
	}{
		{"EADDRINUSE", bindError(syscall.EADDRINUSE), true, false, false, true},
		{"WSAEADDRINUSE", bindError(10048), true, false, false, true},
		{"EACCES", bindError(syscall.EACCES), false, true, false, false},
		{"WSAEACCES", bindError(10013), false, false, true, true},
		{"another errno", bindError(syscall.EINVAL), false, false, false, false},
		{"no errno", errors.New("other"), false, false, false, false},
		{"nil", nil, false, false, false, false},
	}
	for _, c := range cases {
		if got := InUse(c.err); got != c.inUse {
			t.Errorf("%s: InUse %v, want %v", c.name, got, c.inUse)
		}
		if got := Denied(c.err); got != c.denied {
			t.Errorf("%s: Denied %v, want %v", c.name, got, c.denied)
		}
		if got := Held(c.err); got != c.held {
			t.Errorf("%s: Held %v, want %v", c.name, got, c.held)
		}
		if got := Taken(c.err); got != c.taken {
			t.Errorf("%s: Taken %v, want %v", c.name, got, c.taken)
		}
	}
}
