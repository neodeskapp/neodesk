package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "wazuh pack export" writes the files checked in under contrib/wazuh/pack,
// and with --base the same pack at moved ids.
func TestWazuhPackExport(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pack")
	var stdout, stderr bytes.Buffer
	if code := subcommands["wazuh"].run([]string{"pack", "export", "--out", out}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "rule ids 117000 to 117999") {
		t.Errorf("output %q", stdout.String())
	}
	shipped := filepath.Join("..", "contrib", "wazuh", "pack")
	names := []string{"0011-neodesk_decoders.xml", "0011-neodesk_rules.xml", "neodesk_vectors.jsonl", "manifest.json"}
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(shipped, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from contrib/wazuh/pack", name)
		}
	}

	moved := filepath.Join(t.TempDir(), "moved")
	stdout.Reset()
	if code := subcommands["wazuh"].run([]string{"pack", "export", "--base", "101000", "--out", moved}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	rules, err := os.ReadFile(filepath.Join(moved, "0011-neodesk_rules.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rules, []byte(`<rule id="101000" level="0">`)) || bytes.Contains(rules, []byte(`id="117`)) {
		t.Error("--base 101000 did not move the ids")
	}

	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"pack", "export", "--base", "119500", "--out", moved}, 2, "must lie from 100000 to 120000"},
		{[]string{"pack", "export", "--base", "0", "--out", moved}, 2, "must lie from 100000 to 120000"},
		{[]string{"pack", "export", "--base", "9223372036854775807", "--out", moved}, 2, "must lie from 100000 to 120000"},
		{[]string{"pack", "export", "extra"}, 2, "usage"},
		{[]string{"pack"}, 2, "usage"},
		{[]string{"lists", "export"}, 2, "usage"},
		{nil, 2, "usage"},
	} {
		stderr.Reset()
		if code := subcommands["wazuh"].run(c.args, strings.NewReader(""), &stdout, &stderr); code != c.code || !strings.Contains(stderr.String(), c.msg) {
			t.Errorf("%v: exit %d, %q", c.args, code, stderr.String())
		}
	}
}

// The export writes nothing when a destination with a pack file's name
// is someone else's file, and replaces it with --force; its own files
// from an earlier export it replaces.
func TestWazuhPackExportLeavesOtherFiles(t *testing.T) {
	run := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := subcommands["wazuh"].run(append([]string{"pack", "export"}, args...), strings.NewReader(""), &stdout, &stderr)
		return code, stderr.String()
	}
	for _, name := range []string{"manifest.json", "0011-neodesk_rules.xml", "neodesk_vectors.jsonl"} {
		dir := t.TempDir()
		other := []byte(`{"name":"something else"}` + "\n")
		if err := os.WriteFile(filepath.Join(dir, name), other, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, msg := run("--out", dir); code != 1 || !strings.Contains(msg, name+" exists and is not a file of the pack") {
			t.Errorf("%s: exit %d, %q", name, code, msg)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(got, other) {
			t.Errorf("%s was replaced", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("%s: the export wrote %d files although it refused", name, len(entries)-1)
		}
		if code, msg := run("--out", dir, "--force"); code != 0 {
			t.Errorf("%s with --force: exit %d, %q", name, code, msg)
		}
		// Its own files from before it replaces without --force
		if code, msg := run("--out", dir, "--base", "101000"); code != 0 {
			t.Errorf("%s again: exit %d, %q", name, code, msg)
		}
	}
}
