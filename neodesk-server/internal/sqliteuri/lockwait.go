package sqliteuri

import (
	"errors"
	"strconv"
	"time"

	"modernc.org/sqlite"
)

// LockWait is how long a statement waits while another connection holds
// the SQLite file before it fails with SQLITE_BUSY (the busy timeout). The
// console and the signal and API servers use it for their connections on
// one file, and the console's calls to the API server wait longer.
const LockWait = 5 * time.Second

// BusyTimeout is LockWait in the form of the busy_timeout pragma.
var BusyTimeout = strconv.FormatInt(LockWait.Milliseconds(), 10)

// IsBusy reports whether err is SQLite's answer that the file stayed
// locked by another connection for longer than LockWait.
func IsBusy(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() & 0xff {
	case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
		return true
	}
	return false
}
