package listen

import (
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/internal/binderr"
	"github.com/neodeskapp/neodesk/neodesk-server/internal/envvar"
)

// ResolvePort is the port a console listener uses: the configured one,
// unless it is not above zero (then fallback) or below 1024 while the
// process may not bind such ports (then fallback, with a warning). label
// names the listener in the warning ("HTTP", "HTTPS").
func ResolvePort(configured, fallback int, label string, canBindLow func() bool, logf func(format string, args ...any)) int {
	if configured <= 0 {
		return fallback
	}
	if configured <= 1023 && !canBindLow() {
		logf("WARNING: %s port %d requires root or CAP_NET_BIND_SERVICE; using %d instead", label, configured, fallback)
		logf("  → Set HTTPS_PORT=5443 (or CONSOLE_PORT=3375) in .env, use a reverse proxy on :443, or grant CAP_NET_BIND_SERVICE in the systemd unit")
		return fallback
	}
	return configured
}

// CanBindLowPorts reports whether the process counts as one that may
// bind ports below 1024: it runs as root, NEODESK_HAS_BIND_SERVICE is
// on (envvar.Switch), or (on Linux) it has CAP_NET_BIND_SERVICE among its
// effective capabilities.
func CanBindLowPorts(getenv func(string) string) bool {
	if os.Getuid() == 0 {
		return true
	}
	if envvar.SwitchOr(getenv("NEODESK_HAS_BIND_SERVICE"), false) {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return capabilityBit(string(status))
}

var capEffLine = regexp.MustCompile(`(?m)^CapEff:\s*([0-9a-fA-F]+)`)

// capNetBindService is the bit of CAP_NET_BIND_SERVICE in a capability
// set.
const capNetBindService = 10

// capabilityBit reads whether the CapEff line of /proc/self/status has
// CAP_NET_BIND_SERVICE.
func capabilityBit(status string) bool {
	m := capEffLine.FindStringSubmatch(status)
	if m == nil {
		return false
	}
	digits := strings.TrimLeft(m[1], "0")
	// Only the low 64 bits can hold the capabilities there are
	if len(digits) > 16 {
		digits = digits[len(digits)-16:]
	}
	if digits == "" {
		return false
	}
	value, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return false
	}
	return value&(1<<capNetBindService) != 0
}

// InUse reports a listen error because the address is taken.
func InUse(err error) bool { return binderr.InUse(err) }

// Denied reports a listen error because the process may not bind the
// port (a port below 1024 on Unix).
func Denied(err error) bool { return binderr.Denied(err) }

// Held reports the listen error of Windows for a port another program
// holds for itself alone or Windows has reserved.
func Held(err error) bool { return binderr.Held(err) }

// Taken reports a listen error because the port is not free: InUse or
// Held.
func Taken(err error) bool { return binderr.Taken(err) }
