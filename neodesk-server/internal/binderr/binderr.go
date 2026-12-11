// Package binderr tells apart the reasons a listener cannot bind its
// port, on Unix and on Windows.
package binderr

import (
	"errors"
	"syscall"
)

// The Windows socket errors, which syscall does not name.
const (
	wsaEACCES     syscall.Errno = 10013
	wsaEADDRINUSE syscall.Errno = 10048
)

// InUse reports a listen error because the address is taken.
func InUse(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.EADDRINUSE || errno == wsaEADDRINUSE)
}

// Denied reports a listen error because the process may not bind the
// port: a port below 1024 without the right to, on Unix. Windows has no
// such ports; what it calls access denied is Held.
func Denied(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == syscall.EACCES
}

// Held reports the listen error Windows gives (WSAEACCES) when another
// program holds the port for itself alone, or when the port is in a
// range Windows has reserved (netsh interface ipv4 show
// excludedportrange). Either way the port is not free, whoever asks.
func Held(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == wsaEACCES
}

// Taken reports a listen error because the port is not free: InUse or
// Held.
func Taken(err error) bool { return InUse(err) || Held(err) }
