package encode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// FileName is the file the Wazuh agent reads, in the folder wazuh of the
// server's data folder.
const FileName = "neodesk.json"

// File mode of the event files and their folder: the owner writes, the
// group (the Wazuh agent's) reads, nobody else gets in.
const (
	FileMode   os.FileMode = 0o640
	FolderMode os.FileMode = 0o750
)

// FileOptions are the limits of a FileWriter; zero values take the
// defaults.
type FileOptions struct {
	// MaxBytes is the size at which the file is rotated: 50 MB.
	MaxBytes int64
	// Keep is how many rotated files stay (neodesk.json.1 is the newest):
	// 5.
	Keep int
	// MinAge is how long a file is written before it may be rotated: 5
	// minutes. The agent opens the new file only after it read the old one
	// to its end; a second rename before that leaves the file between
	// unread. A busy server's file grows past MaxBytes for that long.
	MinAge time.Duration
	// Group, when not nil, is the group id the folder and the files get,
	// the Wazuh agent's group. nil leaves the group the process gives
	// them.
	Group *int
	// Rate is how many lines a second the writer writes at most: 200. The
	// agent's logcollector queues 1024 lines per file and drops lines when
	// a file grows by more than that between two reads.
	Rate float64
	// Burst is how many lines may be written at once above the rate: 500.
	Burst int
}

func (o FileOptions) withDefaults() FileOptions {
	if o.MaxBytes <= 0 {
		o.MaxBytes = 50 << 20
	}
	if o.Keep <= 0 {
		o.Keep = 5
	}
	if o.MinAge <= 0 {
		o.MinAge = 5 * time.Minute
	}
	if o.Rate <= 0 {
		o.Rate = 200
	}
	if o.Burst <= 0 {
		o.Burst = 500
	}
	return o
}

// ErrNotOneLine is the refusal of a line that is empty, holds a line
// break, or is too long for the agent.
var ErrNotOneLine = errors.New("not exactly one line")

// ErrInUse is the refusal of a second writer for a file this process
// already writes.
var ErrInUse = errors.New("another writer of this process writes the file")

// LineError names the line of a batch that was refused.
type LineError struct {
	Index int
	Err   error
}

func (e *LineError) Error() string { return "line " + strconv.Itoa(e.Index) + ": " + e.Err.Error() }
func (e *LineError) Unwrap() error { return e.Err }

// file is what the writer needs of an open file; tests put faults in.
type file interface {
	io.Writer
	io.ReaderAt
	Truncate(size int64) error
	Sync() error
	Stat() (os.FileInfo, error)
	Chmod(mode os.FileMode) error
	Chown(uid, gid int) error
	Close() error
}

// FileWriter appends lines to the file the Wazuh agent reads. One writer
// per file in a process; its methods may be called from several
// goroutines.
type FileWriter struct {
	path string
	o    FileOptions

	mu     sync.Mutex
	f      file
	size   int64     // bytes of whole lines in the file: what was confirmed
	opened time.Time // when the file was opened or rotated in
	tokens float64
	filled time.Time // when tokens was last topped up
	closed bool

	// test hooks
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	wrap  func(*os.File) file
}

var (
	inUseMu sync.Mutex
	inUse   = map[string]bool{}
)

// OpenFile starts the writer of <dataDir>/wazuh/neodesk.json, making the
// folder and the file when they are missing. A half line at the file's
// end (a crash during a write) is cut off: it was never confirmed.
func OpenFile(dataDir string, o FileOptions) (*FileWriter, error) {
	return openFile(dataDir, o, nil)
}

// openFile is OpenFile with the test hooks of w already set.
func openFile(dataDir string, o FileOptions, set func(w *FileWriter)) (*FileWriter, error) {
	dir, err := filepath.Abs(filepath.Join(dataDir, "wazuh"))
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	inUseMu.Lock()
	defer inUseMu.Unlock()
	if inUse[path] {
		return nil, fmt.Errorf("%s: %w", path, ErrInUse)
	}
	w := &FileWriter{path: path, o: o.withDefaults(), now: time.Now, sleep: sleepCtx,
		wrap: func(f *os.File) file { return f }}
	if set != nil {
		set(w)
	}
	w.tokens = float64(w.o.Burst)
	w.filled = w.now()
	if err := w.mkdir(dir); err != nil {
		return nil, err
	}
	if err := w.open(); err != nil {
		return nil, err
	}
	inUse[path] = true
	return w, nil
}

// Path is the file's path.
func (w *FileWriter) Path() string { return w.path }

func (w *FileWriter) mkdir(dir string) error {
	if err := os.MkdirAll(dir, FolderMode); err != nil {
		return err
	}
	if w.o.Group != nil {
		if err := os.Chown(dir, -1, *w.o.Group); err != nil {
			return fmt.Errorf("group of %s: %w", dir, err)
		}
	}
	return nil
}

// open opens the file at the path, making it when it is missing, with
// the file mode and group, and finds where its last whole line ends.
func (w *FileWriter) open() error {
	if err := w.mkdir(filepath.Dir(w.path)); err != nil {
		return err
	}
	of, err := os.OpenFile(w.path, os.O_RDWR|os.O_CREATE|os.O_APPEND, FileMode)
	if err != nil {
		return err
	}
	f := w.wrap(of)
	fail := func(err error) error {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(FileMode); err != nil {
		return fail(err)
	}
	if w.o.Group != nil {
		if err := f.Chown(-1, *w.o.Group); err != nil {
			return fail(fmt.Errorf("group of %s: %w", w.path, err))
		}
	}
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	size, err := wholeLines(f, fi.Size())
	if err != nil {
		return fail(err)
	}
	if size != fi.Size() {
		if err := f.Truncate(size); err != nil {
			return fail(err)
		}
	}
	w.f, w.size, w.opened = f, size, w.now()
	syncDir(filepath.Dir(w.path))
	return nil
}

// wholeLines is where the last line break of a file of size bytes ends;
// 0 when it has none.
func wholeLines(f io.ReaderAt, size int64) (int64, error) {
	buf := make([]byte, 64<<10)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}

// current makes sure the writer writes to the file that is at the path
// now: one that was deleted or replaced is let go and the path opened
// again; a file that lost bytes it was told to keep is cut back to its
// last whole line.
func (w *FileWriter) current() error {
	if w.f == nil {
		return w.open()
	}
	held, herr := w.f.Stat()
	at, aerr := os.Stat(w.path)
	if herr != nil || aerr != nil || !os.SameFile(held, at) {
		_ = w.f.Close()
		w.f = nil
		return w.open()
	}
	if held.Size() != w.size {
		// a failed write whose bytes could not be taken back, or someone
		// else's: start again at a whole line
		size, err := wholeLines(w.f, held.Size())
		if err != nil {
			return err
		}
		if size != held.Size() {
			if err := w.f.Truncate(size); err != nil {
				return err
			}
		}
		w.size = size
	}
	return nil
}

// Write appends the lines, each with a line break, and returns how many
// of them are on disk: written and synced, in order. An error says why
// the rest isn't; the sink tries those again. A line that is empty,
// holds a line break or is catalogue.MaxLine bytes or longer is refused
// with a *LineError (ErrNotOneLine), after the lines before it. Write
// waits while the lines would go out faster than the options' rate,
// until ctx ends.
func (w *FileWriter) Write(ctx context.Context, lines [][]byte) (int, error) {
	bad := -1
	for i, l := range lines {
		if len(l) == 0 || len(l) >= catalogue.MaxLine || bytes.ContainsAny(l, "\r\n") {
			bad = i
			break
		}
	}
	good := lines
	if bad >= 0 {
		good = lines[:bad]
	}
	done := 0
	for done < len(good) {
		n := min(len(good)-done, w.o.Burst)
		if err := w.take(ctx, n); err != nil {
			return done, err
		}
		k, err := w.write(good[done : done+n])
		done += k
		if err != nil {
			return done, err
		}
	}
	if bad >= 0 {
		return done, &LineError{Index: bad, Err: ErrNotOneLine}
	}
	return done, nil
}

// take waits until n lines may go out at the rate.
func (w *FileWriter) take(ctx context.Context, n int) error {
	for {
		w.mu.Lock()
		now := w.now()
		w.tokens = min(float64(w.o.Burst), w.tokens+now.Sub(w.filled).Seconds()*w.o.Rate)
		w.filled = now
		if w.tokens >= float64(n) {
			w.tokens -= float64(n)
			w.mu.Unlock()
			return nil
		}
		wait := time.Duration((float64(n) - w.tokens) / w.o.Rate * float64(time.Second))
		w.mu.Unlock()
		if err := w.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// write appends lines, rotating the file between two lines when it
// would pass MaxBytes and is old enough.
func (w *FileWriter) write(lines [][]byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, errors.New("the Wazuh event file is closed")
	}
	if err := w.current(); err != nil {
		return 0, err
	}
	done := 0
	var buf []byte
	pending := 0
	for _, l := range lines {
		grow := int64(len(buf) + len(l) + 1)
		if w.size+int64(len(buf)) > 0 && w.size+grow > w.o.MaxBytes && w.now().Sub(w.opened) >= w.o.MinAge {
			if err := w.flush(buf); err != nil {
				return done, err
			}
			done += pending
			buf, pending = buf[:0], 0
			if err := w.rotate(); err != nil {
				return done, err
			}
		}
		buf = append(append(buf, l...), '\n')
		pending++
	}
	if err := w.flush(buf); err != nil {
		return done, err
	}
	return done + pending, nil
}

// flush appends buf and syncs it to disk. On any failure the file is cut
// back to what it held before, so it never ends in half a line or holds
// lines the sink was told failed.
func (w *FileWriter) flush(buf []byte) error {
	if len(buf) == 0 {
		return nil
	}
	n, err := w.f.Write(buf)
	if err == nil && n < len(buf) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = w.f.Sync()
	}
	if err != nil {
		if terr := w.f.Truncate(w.size); terr != nil {
			// current cuts it back before the next write
			return fmt.Errorf("writing %s: %w (and cutting it back: %v)", w.path, err, terr)
		}
		return fmt.Errorf("writing %s: %w", w.path, err)
	}
	w.size += int64(len(buf))
	return nil
}

// rotate renames the file to neodesk.json.1 and the older ones one
// number up, which drops the one past Keep, and opens a new file. The agent reads the
// renamed file to its end and then the new one from its start.
func (w *FileWriter) rotate() error {
	_ = w.f.Close()
	w.f = nil
	old := func(i int) string { return w.path + "." + strconv.Itoa(i) }
	// a rename replaces the file at its new name, so the oldest goes
	for i := w.o.Keep - 1; i >= 1; i-- {
		if err := os.Rename(old(i), old(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(w.path, old(1)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return w.open()
}

// syncDir makes a new or renamed file's name durable. Errors are left:
// the lines themselves are synced, and some systems can't sync a folder.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// Close syncs and closes the file and lets another writer open it.
func (w *FileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	inUseMu.Lock()
	delete(inUse, w.path)
	inUseMu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Sync()
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	w.f = nil
	return err
}
