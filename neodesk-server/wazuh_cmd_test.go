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
	names := []string{"neodesk_decoders.xml", "neodesk_rules.xml", "neodesk_vectors.jsonl", "manifest.json"}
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
	rules, err := os.ReadFile(filepath.Join(moved, "neodesk_rules.xml"))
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
