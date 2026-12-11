package console

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestBindFailureLines: the lines a console port that cannot be bound
// gets. Windows calls a port another program holds for itself alone, or
// one it has reserved, "access denied" (10013): that is named as a held
// port with the commands that show who holds it, not as a missing right
// with advice about ports below 1024.
func TestBindFailureLines(t *testing.T) {
	bind := func(errno syscall.Errno) error {
		return &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", errno)}
	}
	held := strings.Join(bindFailureLines("HTTP", 3375, bind(10013)), "\n")
	for _, want := range []string{
		"ERROR: HTTP port 3375 is held by another program or reserved by Windows",
		"Get-NetTCPConnection -LocalPort 3375",
		"excludedportrange",
		"CONSOLE_PORT",
	} {
		if !strings.Contains(held, want) {
			t.Errorf("WSAEACCES: %q lacks %q", held, want)
		}
	}
	if strings.Contains(held, "1024") || strings.Contains(held, "permission denied") {
		t.Errorf("WSAEACCES reads like a rights problem: %q", held)
	}
	denied := strings.Join(bindFailureLines("HTTPS", 443, bind(syscall.EACCES)), "\n")
	if !strings.Contains(denied, "Cannot bind HTTPS port 443") || !strings.Contains(denied, "CAP_NET_BIND_SERVICE") {
		t.Errorf("EACCES: %q", denied)
	}
	for _, errno := range []syscall.Errno{syscall.EADDRINUSE, 10048} {
		if got := bindFailureLines("HTTP", 3375, bind(errno)); len(got) != 1 || got[0] != "ERROR: HTTP port 3375 is already in use" {
			t.Errorf("errno %d: %q", errno, got)
		}
	}
	if got := bindFailureLines("HTTP", 3375, bind(syscall.EINVAL)); got != nil {
		t.Errorf("another error: %q, want no lines", got)
	}
}
