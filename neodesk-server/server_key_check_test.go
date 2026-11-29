package main

import (
	"path/filepath"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/config"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

func keyCheckDB(t *testing.T) db.Database {
	t.Helper()
	database, err := db.OpenSQLite(filepath.Join(t.TempDir(), "keycheck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	return database
}

// The first start of a new install (freshInstall, as for the enrollment
// mode) turns the server key check on and stores it; an install that had
// a key pair, a device or an account before keeps accepting devices
// without the key. What is stored wins from then on,
// also at a reload.
func TestTheServerKeyCheckIsDecidedAtTheFirstStart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keyBefore bool
		device    bool
		account   bool
		want      bool
		source    string
	}{
		{"new install", false, false, false, true, "new install"},
		{"key file from before", true, false, false, false, "existing install"},
		{"device from before", false, true, false, false, "existing install"},
		{"account from before", false, false, true, false, "existing install"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := keyCheckDB(t)
			if tc.device {
				if err := database.UpsertPeer(&db.Peer{ID: "OLDPC0001", UUID: "u1", Status: "OFFLINE"}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.account {
				if err := database.CreateUser(&db.User{Username: "admin", PasswordHash: "x", Role: "admin"}); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.DefaultConfig()
			cfg.SetServerKeyCheck(!tc.want)
			source, err := applyServerKeyCheck(cfg, database, tc.keyBefore)
			if err != nil || source != tc.source || cfg.ServerKeyCheck() != tc.want {
				t.Fatalf("first start = (%q, %v), check %v; want (%q), %v", source, err, cfg.ServerKeyCheck(), tc.source, tc.want)
			}
			// The next start sees the key file and the stored decision
			cfg2 := config.DefaultConfig()
			if source, _ := applyServerKeyCheck(cfg2, database, true); source != "database" || cfg2.ServerKeyCheck() != tc.want {
				t.Errorf("next start = %q, check %v; want the stored %v", source, cfg2.ServerKeyCheck(), tc.want)
			}
		})
	}
}

// Turning the check on in the console stores "on"; a reload (another pod
// changed it) reads it.
func TestReloadReadsTheServerKeyCheck(t *testing.T) {
	database := keyCheckDB(t)
	cfg := config.DefaultConfig()
	if _, err := applyServerKeyCheck(cfg, database, true); err != nil || cfg.ServerKeyCheck() {
		t.Fatalf("existing install: %v, check %v", err, cfg.ServerKeyCheck())
	}
	if err := database.SetConfig(config.ServerKeyCheckKey, "on"); err != nil {
		t.Fatal(err)
	}
	if err := reloadEnvConfig(cfg, database); err != nil {
		t.Fatal(err)
	}
	if !cfg.ServerKeyCheck() {
		t.Error("the reload did not read the stored check")
	}
}
