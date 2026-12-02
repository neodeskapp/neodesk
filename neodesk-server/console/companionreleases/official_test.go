package companionreleases

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// otherKey is a release key of the server's own, which the official
// releases are not signed with.
func otherKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

// officialKey makes the fixture's key the official one for the test.
func officialKey(t *testing.T, f *releaseFixture) {
	t.Helper()
	was := officialPublicKey
	officialPublicKey = f.public
	t.Cleanup(func() { officialPublicKey = was })
}

// A server with a release key of its own still imports the official
// release, into a cache of its own, and offers that one to generic
// Companions; its own cache keeps only releases signed with its key
// (#377).
func TestOwnKeyStillImportsTheOfficialRelease(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	officialKey(t, f)
	s := f.service(t, t.TempDir(), "agent/\n")
	s.opts.PublicKey = otherKey(t)
	ctx := context.Background()

	if _, err := s.ImportLatest(ctx); err == nil || err.Error() != "generic_agent_release_signature_invalid" {
		t.Fatalf("own import of the official release: %v", err)
	}
	updates := s.Updates()
	if updates == s || updates.Root() == s.Root() {
		t.Fatal("a server with its own key offers its own releases to generic Companions")
	}
	imported, err := s.ImportOfficial(ctx, true)
	if err != nil || imported == nil || imported.Tag != "support-v2.0.0" {
		t.Fatalf("official import: %v, %v", imported, err)
	}
	if signed, ok := updates.LatestSigned(); !ok || signed.Tag != "support-v2.0.0" {
		t.Errorf("offered: %+v, %v", signed, ok)
	}
	if own := s.ListCached(); len(own) != 0 {
		t.Errorf("the official release went into the own cache: %+v", own)
	}
	if state := updates.AutoImport(); state.LastImport != "support-v2.0.0" {
		t.Errorf("official import state: %+v", state)
	}
	if state := s.AutoImport(); state.LastImport != "" {
		t.Errorf("own import state took the official import: %+v", state)
	}
	if again, err := s.ImportOfficial(ctx, true); again != nil || err != nil {
		t.Errorf("second look: %v, %v", again, err)
	}
}

// The pause of the automatic import holds for the official import too;
// an import by hand runs anyway.
func TestOfficialImportFollowsThePause(t *testing.T) {
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	officialKey(t, f)
	s := f.service(t, t.TempDir(), "agent/\n")
	s.opts.PublicKey = otherKey(t)
	if _, err := s.SetPaused(true, "admin"); err != nil {
		t.Fatal(err)
	}
	if imported, err := s.ImportOfficial(context.Background(), true); imported != nil || err != nil || len(f.gh.requests) != 0 {
		t.Fatalf("paused: %v, %v, %d requests", imported, err, len(f.gh.requests))
	}
	if imported, err := s.ImportOfficial(context.Background(), false); err != nil || imported == nil {
		t.Errorf("by hand while paused: %v, %v", imported, err)
	}
}

// With the official key the server's own cache is the one generic
// Companions update from, and there is no second import.
func TestOfficialKeyHasOneCache(t *testing.T) {
	if got := New(Options{DataDir: t.TempDir()}); got.Updates() != got {
		t.Error("the built-in key gets a second cache")
	}
	f := newRelease(t, zipOf(t, "agent/NeoDesk.exe"))
	officialKey(t, f)
	s := f.service(t, t.TempDir(), "agent/\n")
	if s.Updates() != s {
		t.Error("a second cache with the official key")
	}
	if imported, err := s.ImportOfficial(context.Background(), true); imported != nil || err != nil || len(f.gh.requests) != 0 {
		t.Errorf("official import with the official key: %v, %v, %d requests", imported, err, len(f.gh.requests))
	}
}
