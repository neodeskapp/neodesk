package companionupdates

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/companionreleases"
	"github.com/neodeskapp/neodesk/neodesk-server/console/generator"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

func TestCompanionRolloutPinsPromotesAndRollsBack(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		conflict := func(err error) {
			t.Helper()
			if !errors.Is(err, ErrRollout) {
				t.Fatalf("want rollout conflict, got %v", err)
			}
		}
		_, key, err := ed25519.GenerateKey(nil)
		must(err)
		data, artifacts := t.TempDir(), t.TempDir()
		gen := generator.New(generator.Options{DB: db, DataDir: data, ArtifactDir: artifacts, Embedded: true,
			Env: func() []string {
				return []string{"NEODESK_CUSTOM_CLIENT_SIGNING_SEED=" + base64.StdEncoding.EncodeToString(key.Seed())}
			}})
		bundleID := "profile-1"
		older, newer := "0.0.14", "0.0.15"
		oldHash, newHash := strings.Repeat("a", 48), strings.Repeat("b", 48)
		_, err = gen.CreateBundle(ctx, generator.NewBundle{BundleID: bundleID, Slug: bundleID,
			Name: bundleID, Branding: "{}", BrandingHash: newHash, ProductType: generator.ProductCompanion})
		must(err)
		signedGeneration := func(version, generation string) []byte {
			t.Helper()
			artifact := "signed package " + version
			name := generation + ".zip"
			manifest, err := json.Marshal(generator.EmbeddedManifest{SchemaVersion: 1, SKU: generator.EmbeddedManifestSKU,
				Kind: KindEmbedded, Version: version, Bundle: bundleID, Generation: generation,
				Assets: []generator.ManifestAsset{{Name: name, Platform: "windows", Arch: "x64", Format: "portable",
					SHA256: digest([]byte(artifact)), Size: int64(len(artifact))}}})
			must(err)
			dir := filepath.Join(artifacts, "companion-updates", generation)
			write(t, filepath.Join(artifacts, name), artifact)
			write(t, filepath.Join(dir, manifestName), string(manifest))
			write(t, filepath.Join(dir, signatureName), base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)))
			return manifest
		}
		oldBody := signedGeneration(older, oldHash)
		newBody := signedGeneration(newer, newHash)
		c := &clock{now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
		opts := Options{Store: db, Generator: gen, Releases: companionreleases.New(companionreleases.Options{DataDir: data}),
			Now: c.Now, DataDir: data}
		s := New(opts)
		legacy := "companion-v0.0.16"
		release(t, s.Releases(), legacy, true)
		pt := func(version string) string { return "companion-v" + version }
		device := func(id string) Query {
			t.Helper()
			pub, _, err := ed25519.GenerateKey(nil)
			must(err)
			_, err = db.Exec(ctx, "INSERT INTO peer (id, pk) VALUES (?, ?)", id, []byte(pub))
			must(err)
			return Query{DeviceID: id, Identity: hex.EncodeToString(pub), Kind: KindEmbedded, Bundle: bundleID,
				Platform: "windows", Arch: "x86_64", Format: "portable", Version: older, Protocol: 1}
		}
		pilot, production := device("pilot-1"), device("production-1")
		if got := s.Answer(ctx, pilot); got == nil || got.Version != newer || got.Digest != "" {
			t.Fatalf("unassigned embedded update = %+v", got)
		}
		s.Answer(ctx, production)
		must(s.Assign(ctx, pilot.DeviceID, Pilot))
		must(s.Assign(ctx, production.DeviceID, Production))
		if got := s.Answer(ctx, pilot); got != nil {
			t.Fatalf("unpinned Pilot gets an update: %+v", got)
		}
		conflict(s.SetPin(ctx, Pilot, legacy, "", false))
		must(s.SetPin(ctx, Pilot, pt(newer), "", false))
		got := s.Answer(ctx, pilot)
		if got == nil || got.Version != newer || got.Digest != digest(newBody) || got.Rollback {
			t.Fatalf("Pilot target = %+v", got)
		}
		if got := s.Answer(ctx, production); got != nil {
			t.Fatalf("Production received the Pilot target: %+v", got)
		}
		conflict(s.Promote(ctx, pt(newer), ""))
		pilot.FailedManifest = got.Digest
		s.Answer(ctx, pilot)
		state, err := s.Rollout(ctx)
		must(err)
		if state.Groups[0].Results["failed"] != 1 {
			t.Fatalf("pilot results: %+v", state.Groups[0].Results)
		}
		c.now = c.now.Add(time.Second)
		pilot.Version, pilot.FailedManifest = newer, ""
		s.Answer(ctx, pilot)
		must(s.Promote(ctx, pt(newer), ""))
		if got := s.Answer(ctx, production); got == nil || got.Version != newer || got.Digest != digest(newBody) {
			t.Fatalf("Production did not receive the tested build: %+v", got)
		}
		conflict(s.SetPin(ctx, Production, pt(older), pt(newer), false))
		conflict(s.SetPin(ctx, Production, pt(older), "", true))
		production.Version = newer
		s.Answer(ctx, production)
		must(s.SetPin(ctx, Production, pt(older), pt(newer), true))
		s = New(opts)
		got = s.Answer(ctx, production)
		if got == nil || !got.Rollback || got.From != newer || got.Version != older ||
			got.Digest != digest(oldBody) || got.Base != EmbeddedPath+bundleID+"."+oldHash+"/" {
			t.Fatalf("persisted rollback = %+v", got)
		}
		path := got.Base + manifestName
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != string(oldBody) {
			t.Fatalf("rollback manifest HTTP %d: %s", rec.Code, rec.Body.String())
		}
		production.Version = "0.0.16"
		if got := s.Answer(ctx, production); got != nil {
			t.Fatalf("rollback authorizes an unrelated version: %+v", got)
		}
		production.Version = older
		production.Protocol = 0
		if got := s.Answer(ctx, production); got != nil {
			t.Fatalf("a rolled-back Companion remains pinned: %+v", got)
		}
		must(s.Assign(ctx, production.DeviceID, ""))
		if got := s.Answer(ctx, production); got == nil || got.Version != newer || got.Rollback {
			t.Fatalf("unassign did not restore automatic selection: %+v", got)
		}
		replacementKey, _, err := ed25519.GenerateKey(nil)
		must(err)
		_, err = db.Exec(ctx, "UPDATE peer SET pk = ? WHERE id = ?", []byte(replacementKey), pilot.DeviceID)
		must(err)
		pilot.Identity, pilot.Version = hex.EncodeToString(replacementKey), older
		if got := s.Answer(ctx, pilot); got == nil || got.Digest != "" {
			t.Fatalf("a new enrollment inherited the old Pilot pin: %+v", got)
		}
	})
}
