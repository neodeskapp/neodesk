//go:build !windows

package wazuh

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// readHandFile reads a file the admin wrote for the server, at most max
// bytes: only a regular file with one link, owned by the server's own
// account and writable by nobody else, opened without following a link
// and without blocking. A list someone else can write would choose both
// the address and the hash of what devices install.
func readHandFile(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("it is a link")
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular():
		return nil, errors.New("it is not a regular file")
	case !ok || st.Nlink != 1:
		return nil, errors.New("it has more than one link")
	case int(st.Uid) != os.Geteuid():
		return nil, errors.New("it isn't owned by the server's account")
	case info.Mode().Perm()&0o022 != 0:
		return nil, errors.New("others can write it")
	case info.Size() > max:
		return nil, errors.New("it is too large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("it is too large")
	}
	return raw, nil
}
