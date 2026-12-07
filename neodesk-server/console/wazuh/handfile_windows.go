//go:build windows

package wazuh

import (
	"errors"
	"io"
	"os"
)

// readHandFile reads a file the admin wrote for the server, at most max
// bytes: only a regular file, not a link. Who may write it is the
// folder's access list on Windows.
func readHandFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	if info.Size() > max {
		return nil, errors.New("it is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("it is too large")
	}
	return raw, nil
}
