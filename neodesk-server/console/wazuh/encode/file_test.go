package encode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// clock is a time that moves only when told to, also by the writer's
// waits.
type clock struct {
	mu    sync.Mutex
	t     time.Time
	slept time.Duration
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
func (c *clock) sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.t, c.slept = c.t.Add(d), c.slept+d
	c.mu.Unlock()
	return nil
}

// faulty is a file that fails as told: the next write writes half its
// bytes and fails, the next sync or truncate fails. It records how much
// of the file was synced.
type faulty struct {
	*os.File
	mu           sync.Mutex
	failWrite    error
	failSync     error
	failTruncate error
	syncs        int
	synced       int64
}

func (f *faulty) Write(b []byte) (int, error) {
	f.mu.Lock()
	err := f.failWrite
	f.failWrite = nil
	f.mu.Unlock()
	if err != nil {
		n, _ := f.File.Write(b[:len(b)/2])
		return n, err
	}
	return f.File.Write(b)
}

func (f *faulty) Sync() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failSync; err != nil {
		f.failSync = nil
		return err
	}
	f.syncs++
	if fi, err := f.File.Stat(); err == nil {
		f.synced = fi.Size()
	}
	return f.File.Sync()
}

func (f *faulty) Truncate(n int64) error {
	f.mu.Lock()
	err := f.failTruncate
	f.failTruncate = nil
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.File.Truncate(n)
}

// opened is a writer in a temp folder with a clock and faulty files; the
// last opened file is in files[len-1].
type opened struct {
	*FileWriter
	clock *clock
	files []*faulty
	dir   string
}

func openTest(t *testing.T, o FileOptions) *opened {
	t.Helper()
	dir := t.TempDir()
	return openIn(t, dir, o)
}

func openIn(t *testing.T, dir string, o FileOptions) *opened {
	t.Helper()
	ot := &opened{clock: &clock{t: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}, dir: dir}
	w, err := openFile(dir, o, func(w *FileWriter) {
		w.now, w.sleep = ot.clock.now, ot.clock.sleep
		w.wrap = func(f *os.File) file {
			ff := &faulty{File: f}
			ot.files = append(ot.files, ff)
			return ff
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ot.FileWriter = w
	t.Cleanup(func() { _ = w.Close() })
	return ot
}

func (o *opened) last() *faulty { return o.files[len(o.files)-1] }

func lines(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, x := range s {
		out[i] = []byte(x)
	}
	return out
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFileAppendsLinesAndSyncsThem(t *testing.T) {
	w := openTest(t, FileOptions{})
	if want := filepath.Join(w.dir, "wazuh", "neodesk.json"); w.Path() != want {
		t.Fatalf("path %s, want %s", w.Path(), want)
	}
	for _, batch := range [][][]byte{lines(`{"a":1}`, `{"b":2}`), lines(`{"c":3}`)} {
		n, err := w.Write(context.Background(), batch)
		if err != nil || n != len(batch) {
			t.Fatalf("wrote %d: %v", n, err)
		}
		// what Write confirmed is synced
		if fi, _ := os.Stat(w.Path()); w.last().synced != fi.Size() {
			t.Fatalf("synced %d of %d bytes", w.last().synced, fi.Size())
		}
	}
	if got := read(t, w.Path()); got != "{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n" {
		t.Fatalf("file holds %q", got)
	}
	if w.last().syncs != 2 {
		t.Errorf("%d syncs for two writes", w.last().syncs)
	}
}

func TestFileModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	groups, _ := os.Getgroups()
	gid := os.Getgid()
	for _, g := range groups {
		if g != gid {
			gid = g // a group that is not the default, so the test sees the change
			break
		}
	}
	w := openTest(t, FileOptions{Group: &gid})
	if _, err := w.Write(context.Background(), lines("{}")); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(w.Path())
	di, _ := os.Stat(filepath.Dir(w.Path()))
	if fi.Mode().Perm() != 0o640 || di.Mode().Perm() != 0o750 {
		t.Fatalf("file %v, folder %v", fi.Mode().Perm(), di.Mode().Perm())
	}
	if st := fi.Sys().(*syscall.Stat_t); int(st.Gid) != gid {
		t.Fatalf("group %d, want %d", st.Gid, gid)
	}
	if st := di.Sys().(*syscall.Stat_t); int(st.Gid) != gid {
		t.Fatalf("folder group %d, want %d", st.Gid, gid)
	}
	// a file someone opened up is closed again when the writer opens it
	_ = w.Close()
	if err := os.Chmod(w.Path(), 0o666); err != nil {
		t.Fatal(err)
	}
	w2 := openIn(t, w.dir, FileOptions{})
	if fi, _ := os.Stat(w2.Path()); fi.Mode().Perm() != 0o640 {
		t.Fatalf("file %v after opening again", fi.Mode().Perm())
	}
}

func TestFileRefusesWhatIsNotOneLine(t *testing.T) {
	long := `{"x":"` + strings.Repeat("x", catalogue.MaxLine) + `"}`
	for _, bad := range []string{"", "a\nb", "a\r", "\n", long} {
		w := openTest(t, FileOptions{})
		n, err := w.Write(context.Background(), lines(`{"ok":1}`, bad, `{"ok":2}`))
		var le *LineError
		if n != 1 || !errors.As(err, &le) || le.Index != 1 || !errors.Is(err, ErrNotOneLine) {
			t.Fatalf("%q: wrote %d: %v", bad, n, err)
		}
		if got := read(t, w.Path()); got != "{\"ok\":1}\n" {
			t.Fatalf("%q: file holds %q", bad, got)
		}
	}
	w := openTest(t, FileOptions{})
	edge := `"` + strings.Repeat("x", catalogue.MaxLine-3) + `"`
	if n, err := w.Write(context.Background(), lines(edge)); n != 1 || err != nil {
		t.Fatalf("a line of %d bytes: %d, %v", len(edge), n, err)
	}
}

// numbered writes count lines of about 50 bytes from from on, in batches.
func numbered(t *testing.T, w *opened, from, count, batch int) {
	t.Helper()
	for i := from; i < from+count; i += batch {
		var b [][]byte
		for j := i; j < i+batch && j < from+count; j++ {
			b = append(b, []byte(fmt.Sprintf(`{"n":%06d,"pad":"%s"}`, j, strings.Repeat("p", 30))))
		}
		if n, err := w.Write(context.Background(), b); err != nil || n != len(b) {
			t.Fatalf("wrote %d of %d: %v", n, len(b), err)
		}
		w.clock.add(time.Second)
	}
}

func TestFileRotates(t *testing.T) {
	w := openTest(t, FileOptions{MaxBytes: 1000, Keep: 3, MinAge: time.Second, Rate: 1e9, Burst: 1000})
	numbered(t, w, 0, 400, 7)
	var all []string
	for _, name := range []string{".3", ".2", ".1", ""} {
		b := read(t, w.Path()+name)
		if len(b) > 1000 || !strings.HasSuffix(b, "\n") {
			t.Fatalf("%s: %d bytes, ends %q", name, len(b), b[len(b)-3:])
		}
		all = append(all, strings.Split(strings.TrimSuffix(b, "\n"), "\n")...)
	}
	if _, err := os.Stat(w.Path() + ".4"); !os.IsNotExist(err) {
		t.Fatalf(".4 exists: %v", err)
	}
	// the kept files hold the newest lines, in order, each once
	first := 400 - len(all)
	for i, l := range all {
		if want := fmt.Sprintf(`{"n":%06d,`, first+i); !strings.HasPrefix(l, want) {
			t.Fatalf("line %d is %s, want %s...", i, l, want)
		}
	}
	if len(all) < 50 {
		t.Fatalf("only %d lines kept", len(all))
	}
}

// A file is not rotated again before MinAge: the agent would skip the
// file between. It grows past MaxBytes meanwhile.
func TestFileRotationWaitsForMinAge(t *testing.T) {
	w := openTest(t, FileOptions{MaxBytes: 1000, Keep: 3, MinAge: time.Hour, Rate: 1e9, Burst: 1000})
	numbered(t, w, 0, 60, 10) // 60 seconds, about 3000 bytes
	if _, err := os.Stat(w.Path() + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated before MinAge: %v", err)
	}
	if fi, _ := os.Stat(w.Path()); fi.Size() < 2500 {
		t.Fatalf("file of %d bytes", fi.Size())
	}
	w.clock.add(time.Hour)
	numbered(t, w, 60, 1, 1)
	if b := read(t, w.Path()+".1"); !strings.Contains(b, `"n":000059`) || strings.Contains(b, `"n":000060`) {
		t.Fatalf(".1 holds %d bytes", len(b))
	}
	if b := read(t, w.Path()); !strings.HasPrefix(b, `{"n":000060`) {
		t.Fatalf("new file holds %q", b)
	}
	// and not again for another hour
	numbered(t, w, 61, 40, 10)
	if _, err := os.Stat(w.Path() + ".2"); !os.IsNotExist(err) {
		t.Fatalf("rotated twice within MinAge: %v", err)
	}
}

// A full disk: the half written batch is taken back, Write reports the
// error and 0 lines, and the next Write goes on where the file was.
func TestFileFullDisk(t *testing.T) {
	w := openTest(t, FileOptions{})
	ctx := context.Background()
	if _, err := w.Write(ctx, lines(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	w.last().failWrite = syscall.ENOSPC
	n, err := w.Write(ctx, lines(`{"b":2}`, `{"c":3}`))
	if n != 0 || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("wrote %d: %v", n, err)
	}
	if got := read(t, w.Path()); got != "{\"a\":1}\n" {
		t.Fatalf("file holds %q after the failure", got)
	}
	if n, err := w.Write(ctx, lines(`{"b":2}`, `{"c":3}`)); n != 2 || err != nil {
		t.Fatalf("again: %d, %v", n, err)
	}
	if got := read(t, w.Path()); got != "{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n" {
		t.Fatalf("file holds %q", got)
	}

	// a failed sync takes the lines back too: they were not confirmed
	w.last().failSync = syscall.EIO
	if n, err := w.Write(ctx, lines(`{"d":4}`)); n != 0 || !errors.Is(err, syscall.EIO) {
		t.Fatalf("failed sync: %d, %v", n, err)
	}
	if got := read(t, w.Path()); strings.Contains(got, `"d"`) {
		t.Fatalf("unsynced line kept: %q", got)
	}

	// the bytes can't be taken back either: the next write cuts the half
	// line off before it writes
	w.last().failWrite, w.last().failTruncate = syscall.ENOSPC, syscall.EIO
	if n, err := w.Write(ctx, lines(`{"e":5}`)); n != 0 || err == nil {
		t.Fatalf("double failure: %d, %v", n, err)
	}
	if got := read(t, w.Path()); !strings.HasSuffix(got, `{"e"`) {
		t.Fatalf("expected the half line in the file now, got %q", got)
	}
	if n, err := w.Write(ctx, lines(`{"e":5}`)); n != 1 || err != nil {
		t.Fatalf("after the double failure: %d, %v", n, err)
	}
	if got := read(t, w.Path()); got != "{\"a\":1}\n{\"b\":2}\n{\"c\":3}\n{\"e\":5}\n" {
		t.Fatalf("file holds %q", got)
	}
}

func TestFileDeletedOrReplaced(t *testing.T) {
	w := openTest(t, FileOptions{})
	ctx := context.Background()
	if _, err := w.Write(ctx, lines(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(w.Path()); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(ctx, lines(`{"b":2}`)); n != 1 || err != nil {
		t.Fatalf("after deletion: %d, %v", n, err)
	}
	if got := read(t, w.Path()); got != "{\"b\":2}\n" {
		t.Fatalf("file holds %q", got)
	}
	if fi, _ := os.Stat(w.Path()); fi.Mode().Perm() != FileMode {
		t.Fatalf("new file has mode %v", fi.Mode().Perm())
	}
	// someone puts another file there, ending in half a line
	other := filepath.Join(w.dir, "other")
	if err := os.WriteFile(other, []byte("{\"x\":0}\n{\"half"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, w.Path()); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(ctx, lines(`{"c":3}`)); n != 1 || err != nil {
		t.Fatalf("after replacement: %d, %v", n, err)
	}
	if got := read(t, w.Path()); got != "{\"x\":0}\n{\"c\":3}\n" {
		t.Fatalf("file holds %q", got)
	}
	// the folder is gone
	if err := os.RemoveAll(filepath.Dir(w.Path())); err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(ctx, lines(`{"d":4}`)); n != 1 || err != nil {
		t.Fatalf("after the folder went: %d, %v", n, err)
	}
}

// A crash during a write leaves half a line; it was never confirmed and
// is cut off when the writer starts.
func TestFileCutsAHalfLineAtStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wazuh", FileName)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"a\":1}\n{\"b\":"), 0o640); err != nil {
		t.Fatal(err)
	}
	w := openIn(t, dir, FileOptions{})
	if _, err := w.Write(context.Background(), lines(`{"b":2}`)); err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); got != "{\"a\":1}\n{\"b\":2}\n" {
		t.Fatalf("file holds %q", got)
	}
	// a file of one half line only
	_ = w.Close()
	if err := os.WriteFile(path, []byte(strings.Repeat("h", 70000)), 0o640); err != nil {
		t.Fatal(err)
	}
	w = openIn(t, dir, FileOptions{})
	if fi, _ := os.Stat(path); fi.Size() != 0 {
		t.Fatalf("%d bytes left", fi.Size())
	}
}

func TestFileOneWriterPerPath(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenFile(dir, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(dir+"/.", FileOptions{}); !errors.Is(err, ErrInUse) {
		t.Fatalf("second writer: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(context.Background(), lines("{}")); err == nil {
		t.Fatal("a closed writer wrote")
	}
	w2, err := OpenFile(dir, FileOptions{})
	if err != nil {
		t.Fatalf("after Close: %v", err)
	}
	_ = w2.Close()
}

// Lines go out at the rate; a burst goes at once.
func TestFilePacing(t *testing.T) {
	w := openTest(t, FileOptions{Rate: 10, Burst: 5})
	ctx := context.Background()
	numbered := func(n int) [][]byte {
		var b [][]byte
		for i := 0; i < n; i++ {
			b = append(b, []byte("{}"))
		}
		return b
	}
	if _, err := w.Write(ctx, numbered(5)); err != nil || w.clock.slept != 0 {
		t.Fatalf("burst waited %v: %v", w.clock.slept, err)
	}
	if n, err := w.Write(ctx, numbered(12)); n != 12 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	// 12 more lines at 10 a second, none left of the burst
	if s := w.clock.slept; s < 1150*time.Millisecond || s > 1250*time.Millisecond {
		t.Fatalf("waited %v for 12 lines at 10 a second", s)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if n, err := w.Write(canceled, numbered(3)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %d, %v", n, err)
	}
	if strings.Count(read(t, w.Path()), "\n") != 17 {
		t.Fatal("wrong number of lines")
	}
}

// Writers on several goroutines never mix their lines.
func TestFileConcurrentWrites(t *testing.T) {
	w := openTest(t, FileOptions{MaxBytes: 4000, MinAge: time.Nanosecond, Keep: 50, Rate: 1e9, Burst: 1000})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				l := []byte(fmt.Sprintf(`{"g":%d,"i":%d,"pad":"%s"}`, g, i, strings.Repeat("x", 40)))
				if _, err := w.Write(context.Background(), [][]byte{l, l}); err != nil {
					t.Error(err)
					return
				}
				w.clock.add(time.Millisecond)
			}
		}(g)
	}
	wg.Wait()
	matches, _ := filepath.Glob(w.Path() + "*")
	total := 0
	for _, m := range matches {
		for _, l := range bytes.Split(bytes.TrimSuffix([]byte(read(t, m)), []byte("\n")), []byte("\n")) {
			if !bytes.HasPrefix(l, []byte(`{"g":`)) || !bytes.HasSuffix(l, []byte(`"}`)) || bytes.Count(l, []byte("{")) != 1 {
				t.Fatalf("%s: mixed line %q", m, l)
			}
			total++
		}
	}
	if total != 800 {
		t.Fatalf("%d lines, want 800", total)
	}
}
