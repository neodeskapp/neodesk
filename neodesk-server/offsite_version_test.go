package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeRestic puts a restic on PATH that prints version and answers
// "cat config" with an ID of its repository, as restic does.
func fakeRestic(t *testing.T, version string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake restic is a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"version) echo '" + version + "' ;;\n" +
		"cat) printf '{\"id\":\"%s\"}\\n' \"$(printf %s \"$RESTIC_REPOSITORY\" | sha256sum | cut -c1-64)\" ;;\n" +
		"*) exit 1 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "restic"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func offsiteRepos(t *testing.T) offsiteConfig {
	t.Helper()
	dir := t.TempDir()
	cfg := offsiteConfig{Installation: "desk", DataRepository: filepath.Join(dir, "data.env"), KeyRepository: filepath.Join(dir, "keys.env")}
	for name, env := range map[string]string{"data": cfg.DataRepository, "keys": cfg.KeyRepository} {
		pw := filepath.Join(dir, name+".pw")
		if err := os.WriteFile(pw, []byte("pw-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
		text := "RESTIC_REPOSITORY=" + filepath.Join(dir, name) + "\nRESTIC_PASSWORD_FILE=" + pw + "\n"
		if err := os.WriteFile(env, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

// A restic older than 0.18 prints no JSON for "restic tag --json", so the
// backup would fail after writing its snapshots. It is refused up front,
// naming the version; 0.18 and newer pass.
func TestOffsiteRefusesAnOldRestic(t *testing.T) {
	for _, tc := range []struct {
		version, err string
	}{
		{"restic 0.17.3 compiled with go1.23.3 on linux/amd64", "restic 0.17.3 is too old"},
		{"restic 0.16.4 (v0.16.4-0-gabc) compiled with go1.22 on linux/amd64", "restic 0.16.4 is too old"},
		{"something else", "printed no version number"},
		{"restic 0.18.0 compiled with go1.24.1 on linux/amd64", ""},
		{"restic 0.18.1-dev (compiled manually) compiled with go1.24.4 on linux/amd64", ""},
		{"restic 1.0.0 compiled with go1.26 on linux/amd64", ""},
	} {
		t.Run(tc.version, func(t *testing.T) {
			fakeRestic(t, tc.version)
			_, _, err := openRecoveryRepos(context.Background(), offsiteRepos(t))
			if tc.err == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("error %v, want one with %q", err, tc.err)
			}
		})
	}
}
