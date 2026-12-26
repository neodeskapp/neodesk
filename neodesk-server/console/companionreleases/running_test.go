package companionreleases

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gated is a body that sends nothing until open is closed, then its bytes,
// or broken after half of them when broken is set.
type gated struct {
	open    chan struct{}
	asked   chan struct{}
	body    []byte
	broken  bool
	started bool
}

func (g *gated) Read(p []byte) (int, error) {
	if !g.started {
		g.started = true
		close(g.asked)
		<-g.open
	}
	if g.broken {
		if len(g.body) <= len(p)/2 && len(g.body) > 0 {
			n := copy(p, g.body[:len(g.body)/2])
			g.body = nil
			return n, nil
		}
		return 0, io.ErrUnexpectedEOF
	}
	if len(g.body) == 0 {
		return 0, io.EOF
	}
	n := copy(p, g.body)
	g.body = g.body[n:]
	return n, nil
}

func (g *gated) Close() error { return nil }

// slowFile makes the fixture send one of its files only once open is
// closed: the download of a large asset on a slow line.
func slowFile(f *releaseFixture, name string, broken bool) *gated {
	g := &gated{open: make(chan struct{}), asked: make(chan struct{}), body: f.files[name], broken: broken}
	f.gh.answers["https://objects.githubusercontent.com/files/"+name] = func() *http.Response {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: g}
	}
	return g
}

func waitFor(t *testing.T, ch chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatal("the download never started")
	}
}

// One import of a cache runs at a time: while a slow download runs, a
// second import by hand and the automatic one are told so before they
// ask GitHub anything, the first ends with its release stored, and the
// automatic import's state is left alone.
func TestOneImportAtATime(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	s := f.service(t, t.TempDir(), "agent/\nagent/neodesk\n")
	slow := slowFile(f, "agent-linux.tar.gz", false)
	type result struct {
		imported Imported
		err      error
	}
	done := make(chan result, 1)
	go func() {
		imported, err := s.ImportLatest(context.Background())
		done <- result{imported, err}
	}()
	waitFor(t, slow.asked)
	if !s.Importing() {
		t.Error("Importing is false while the import runs")
	}
	if s.CacheExists() {
		t.Error("the first import that still runs counts as an imported release")
	}
	f.gh.mu.Lock()
	asked := len(f.gh.requests)
	f.gh.mu.Unlock()
	if _, err := s.ImportLatest(context.Background()); !errors.Is(err, ErrImportRunning) {
		t.Errorf("a second import while one runs: %v", err)
	}
	before := s.AutoImport()
	if imported, _, err := s.ImportIfDue(context.Background()); imported != nil || err != nil || s.AutoImport() != before {
		t.Errorf("the automatic import while one runs: %v %v, state %+v", imported, err, s.AutoImport())
	}
	f.gh.mu.Lock()
	if len(f.gh.requests) != asked {
		t.Errorf("the refused imports asked GitHub: %v", f.gh.requests[asked:])
	}
	f.gh.mu.Unlock()
	close(slow.open)
	got := <-done
	if got.err != nil || got.imported.Tag != "support-v2.0.0" {
		t.Fatalf("the slow import: %+v %v", got.imported, got.err)
	}
	if s.Importing() {
		t.Error("Importing is still true after the import")
	}
	entries, _ := os.ReadDir(s.Root())
	if len(entries) != 1 || entries[0].Name() != "support-v2.0.0" {
		t.Errorf("the cache after the import: %v", entries)
	}
}

// A download that breaks leaves nothing in the cache: no release folder,
// no staging folder, and the next import takes the release.
func TestABrokenDownloadLeavesNothing(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	s := f.service(t, t.TempDir(), "agent/\nagent/neodesk\n")
	broken := slowFile(f, "agent-linux.tar.gz", true)
	close(broken.open)
	if _, err := s.ImportLatest(context.Background()); err == nil {
		t.Fatal("the broken download imported")
	}
	if entries, _ := os.ReadDir(s.Root()); len(entries) != 0 {
		t.Errorf("the broken download left %v", entries)
	}
	if s.CacheExists() || s.Unfinished() != "" {
		t.Errorf("after the broken download: cache %v, unfinished %q", s.CacheExists(), s.Unfinished())
	}
	if s.Importing() {
		t.Error("the broken import still holds the cache")
	}
	f.gh.answers["https://objects.githubusercontent.com/files/agent-linux.tar.gz"] = reply(http.StatusOK, f.files["agent-linux.tar.gz"])
	if imported, err := s.ImportLatest(context.Background()); err != nil || imported.Tag != "support-v2.0.0" {
		t.Errorf("the next import: %+v %v", imported, err)
	}
}

// A staging folder an import left when its process stopped goes with the
// next import; one younger than an import may run stays.
func TestStaleStagingIsRemoved(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	s := f.service(t, t.TempDir(), "agent/\nagent/neodesk\n")
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	old := filepath.Join(s.Root(), "companion-v0.0.18.tmp-77-1")
	fresh := filepath.Join(s.Root(), "companion-v0.0.18.tmp-78-2")
	for _, dir := range []string{old, fresh} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "half.zip"), "x")
	}
	// A download that takes long writes into a file of a folder made long ago
	for path, age := range map[string]time.Duration{
		filepath.Join(old, "half.zip"): 2 * time.Hour, old: 2 * time.Hour,
		filepath.Join(fresh, "half.zip"): time.Minute, fresh: 2 * time.Hour,
	} {
		_ = os.Chtimes(path, now.Add(-age), now.Add(-age))
	}
	if _, err := s.ImportLatest(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("the stale staging folder is left: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a young staging folder went: %v", err)
	}
}

// When another server on the same data stores the release while this one
// downloads it, the import is told it is imported already, not a file
// system error, and leaves no staging folder.
func TestAReleaseStoredMeanwhileIsAlreadyImported(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	s := f.service(t, t.TempDir(), "agent/\nagent/neodesk\n")
	slow := slowFile(f, "agent-linux.tar.gz", false)
	done := make(chan error, 1)
	go func() {
		_, err := s.ImportLatest(context.Background())
		done <- err
	}()
	waitFor(t, slow.asked)
	other := filepath.Join(s.Root(), "support-v2.0.0")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(other, "manifest.json"), "{}")
	close(slow.open)
	err := <-done
	if !errors.Is(err, ErrAlreadyImported) || err.Error() != "generic_agent_release_already_imported:support-v2.0.0" {
		t.Errorf("the import: %v", err)
	}
	entries, _ := os.ReadDir(s.Root())
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("a staging folder is left: %s", e.Name())
		}
	}
}
