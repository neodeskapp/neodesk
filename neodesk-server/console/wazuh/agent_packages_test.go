package wazuh

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// testHash is a stand-in SHA-512 per file name.
func testHash(file string) string {
	sum := sha512.Sum512([]byte(file))
	return hex.EncodeToString(sum[:])
}

func gzipped(text string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	return b.Bytes()
}

// aptIndexFor is an apt index with the stanzas of two versions of the
// agent and another package, for the architecture in url.
func aptIndexFor(url string) string {
	arch := "amd64"
	if strings.Contains(url, "binary-arm64") {
		arch = "arm64"
	}
	var b strings.Builder
	for _, v := range []string{"4.10.5", "4.14.11"} {
		file := "wazuh-agent_" + v + "-1_" + arch + ".deb"
		b.WriteString("Package: wazuh-agent\nVersion: " + v + "-1\nArchitecture: " + arch + "\nFilename: pool/main/w/wazuh-agent/" + file +
			"\nSize: 13673850\nSHA256: 00\nSHA512: " + testHash(file) + "\nDescription: x\n\n")
	}
	b.WriteString("Package: wazuh-manager\nFilename: pool/main/w/wazuh-manager/wazuh-manager_4.14.11-1_" + arch + ".deb\nSHA512: " +
		testHash("manager") + "\n")
	return b.String()
}

// The package list names each package with the hash the server read:
// MSI and rpm from Wazuh's checksum files, deb from the apt index, which
// wins over a checksum file that disagrees (Wazuh's 4.10.5 deb, measured
// 2026-12-06). A package whose hash can't be read is left out; a list is
// read once a day.
func TestAgentPackagesCarryTheHashTheServerRead(t *testing.T) {
	s := testService(t, nil)
	var fetches atomic.Int32
	stale := strings.Repeat("0", 128) + "  wazuh-agent_4.10.5-1_amd64.deb"
	inner := fakePackageFiles(map[string]string{
		"4.10.5/wazuh-agent_4.10.5-1_amd64.deb.sha512":   stale,
		"4.10.5/wazuh-agent-4.10.5-1.aarch64.rpm.sha512": "",
		"4.10.5/wazuh-agent-4.10.5-1.x86_64.rpm.sha512":  testHash("wazuh-agent-4.10.5-1.x86_64.rpm") + "  some-other-file.rpm",
	})
	s.fetchPackageFile = func(ctx context.Context, url string, max int64) ([]byte, error) {
		fetches.Add(1)
		if !strings.HasPrefix(url, packagesBase) {
			t.Errorf("fetched %s", url)
		}
		return inner(ctx, url, max)
	}
	ctx := t.Context()
	linux, err := s.AgentPackages(ctx, Version{4, 10, 5}, "linux")
	if err != nil {
		t.Fatal(err)
	}
	byFile := map[string]AgentPackage{}
	for _, p := range linux {
		byFile[p.URL[strings.LastIndex(p.URL, "/")+1:]] = p
	}
	deb := byFile["wazuh-agent_4.10.5-1_amd64.deb"]
	if deb.SHA512 != testHash("wazuh-agent_4.10.5-1_amd64.deb") || deb.Size != 13673850 || deb.Arch != "x86_64" ||
		deb.URL != packagesBase+"apt/pool/main/w/wazuh-agent/wazuh-agent_4.10.5-1_amd64.deb" {
		t.Errorf("deb %+v", deb)
	}
	if p := byFile["wazuh-agent_4.10.5-1_arm64.deb"]; p.Arch != "aarch64" || p.SHA512 != testHash("wazuh-agent_4.10.5-1_arm64.deb") {
		t.Errorf("arm64 deb %+v", p)
	}
	if _, ok := byFile["wazuh-agent-4.10.5-1.aarch64.rpm"]; ok {
		t.Error("a package without a checksum is named")
	}
	if _, ok := byFile["wazuh-agent-4.10.5-1.x86_64.rpm"]; ok {
		t.Error("a checksum file for another file is taken")
	}
	if len(linux) != 2 {
		t.Errorf("%d linux packages", len(linux))
	}
	win, err := s.AgentPackages(ctx, Version{4, 10, 5}, "windows")
	if err != nil || len(win) != 1 || win[0].Format != "msi" || win[0].Arch != "any" || win[0].SHA512 != testHash("wazuh-agent-4.10.5-1.msi") {
		t.Fatalf("windows %+v %v", win, err)
	}
	before := fetches.Load()
	if _, err := s.AgentPackages(ctx, Version{4, 10, 5}, "linux"); err != nil || fetches.Load() != before {
		t.Errorf("the list was read again (%d fetches)", fetches.Load()-before)
	}
	// macOS has its pkg for both architectures (the table carries it
	// before any client runs the job there), except for 4.10.5, whose
	// checksum files don't match Wazuh's files
	mac, err := s.AgentPackages(ctx, Version{4, 14, 11}, "macos")
	if err != nil || len(mac) != 2 || mac[0].Format != "pkg" || mac[0].Arch != "x86_64" || mac[1].Arch != "aarch64" ||
		mac[0].URL != packagesBase+"macos/wazuh-agent-4.14.11-1.intel64.pkg" || mac[1].SHA512 != testHash("wazuh-agent-4.14.11-1.arm64.pkg") {
		t.Errorf("macos %+v %v", mac, err)
	}
	if mac, err := s.AgentPackages(ctx, Version{4, 10, 5}, "macos"); !errors.Is(err, ErrNoAgentPackage) {
		t.Errorf("macos 4.10.5 %+v %v", mac, err)
	}
	if _, err := s.AgentPackages(ctx, Version{4, 10, 5}, "freebsd"); !errors.Is(err, ErrNoAgentPackage) {
		t.Errorf("freebsd: %v", err)
	}
}

// A server without a way to packages.wazuh.com names its packages by
// hand; every entry is checked, and then nothing is read from Wazuh.
func TestHandNamedAgentPackages(t *testing.T) {
	s := testService(t, nil)
	s.o.DataDir = t.TempDir()
	s.fetchPackageFile = func(ctx context.Context, url string, max int64) ([]byte, error) {
		t.Errorf("fetched %s", url)
		return nil, errors.New("offline")
	}
	write := func(body string) {
		if err := os.MkdirAll(filepath.Join(s.o.DataDir, "wazuh"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.o.DataDir, "wazuh", HandPackagesFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hash := strings.Repeat("AB", 64)
	write(`[{"os":"linux","arch":"x86_64","format":"deb","version":"4.14.11","url":"https://mirror.lan/a.deb","sha512":"` + hash + `"}]`)
	list, err := s.AgentPackages(t.Context(), Version{4, 14, 11}, "linux")
	if err != nil || len(list) != 1 || list[0].SHA512 != strings.ToLower(hash) || list[0].URL != "https://mirror.lan/a.deb" {
		t.Fatalf("%+v %v", list, err)
	}
	for _, bad := range []string{
		`[{"os":"linux","arch":"x86_64","format":"deb","version":"4.14.11","url":"http://mirror.lan/a.deb","sha512":"` + hash + `"}]`,
		`[{"os":"linux","arch":"x86_64","format":"deb","version":"4.14.11","url":"https://mirror.lan/a.deb","sha512":"abc"}]`,
		`[{"os":"linux","arch":"x86_64","format":"exe","version":"4.14.11","url":"https://mirror.lan/a.deb","sha512":"` + hash + `"}]`,
		`{"not":"a list"}`,
	} {
		write(bad)
		if _, err := s.AgentPackages(t.Context(), Version{4, 14, 11}, "linux"); err == nil {
			t.Errorf("taken: %s", bad)
		}
	}
}

// Wazuh's registration answer is checked before NeoDesk keeps the key:
// the line must name the agent asked for, and nothing of it reaches the
// error.
func TestRegistrationLineIsChecked(t *testing.T) {
	key := strings.Repeat("9f", 32)
	enc := func(line string) string { return base64Std(line) }
	if r, err := registrationOf("017", "pc-1", enc("017 pc-1 any "+key)); err != nil || r.Key != key || r.ID != "017" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, line := range []string{"018 pc-1 any " + key, "017 pc-2 any " + key, "017 pc-1 any " + key[:62], "017 pc-1 " + key, "garbage"} {
		_, err := registrationOf("017", "pc-1", enc(line))
		if err == nil {
			t.Errorf("taken: %q", line)
		} else if strings.Contains(err.Error(), key[:16]) {
			t.Errorf("the key is in the error %q", err)
		}
	}
	if _, err := registrationOf("017", "pc-1", "%%%"); err == nil {
		t.Error("not base64 is taken")
	}
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Wazuh's metadata is read over https from packages.wazuh.com only, on
// every hop: a first request elsewhere and a redirect elsewhere are
// refused before anything is read.
func TestPackageMetadataStaysOnWazuhsHost(t *testing.T) {
	for _, raw := range []string{
		"https://packages.wazuh.com/4.x/checksums/wazuh/4.14.11/x.sha512",
		"https://packages.wazuh.com:443/4.x/a",
	} {
		u, _ := url.Parse(raw)
		if err := packagesHop(u); err != nil {
			t.Errorf("%s refused: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://packages.wazuh.com/4.x/a", "https://packages.wazuh.com.evil.example/4.x/a", "https://mirror.lan/4.x/a",
		"https://packages.wazuh.com:8443/4.x/a", "https://user@packages.wazuh.com/4.x/a",
	} {
		u, _ := url.Parse(raw)
		if err := packagesHop(u); err == nil {
			t.Errorf("%s taken", raw)
		}
	}
	asked := 0
	check := pinRedirects(func(*http.Request, []*http.Request) error { asked++; return nil })
	for raw, ok := range map[string]bool{
		"https://packages.wazuh.com/4.x/b": true, "http://packages.wazuh.com/4.x/b": false, "https://mirror.lan/4.x/b": false,
	} {
		r, _ := http.NewRequest(http.MethodGet, raw, nil)
		if err := check(r, nil); (err == nil) != ok {
			t.Errorf("redirect to %s: %v", raw, err)
		}
	}
	if asked != 1 {
		t.Errorf("the guard's own redirect check ran %d times, want 1", asked)
	}
}

// The hand-written list is read only as a small regular file with one
// link that the server's own account alone can write.
func TestHandListMustBeTheServersOwn(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readHandFile(good, 100); err != nil {
		t.Fatalf("a good file: %v", err)
	}
	wide := filepath.Join(dir, "wide.json")
	_ = os.WriteFile(wide, []byte("[]"), 0o600)
	_ = os.Chmod(wide, 0o666)
	target := filepath.Join(dir, "target.json")
	_ = os.WriteFile(target, []byte("[]"), 0o600)
	link := filepath.Join(dir, "link.json")
	_ = os.Symlink(target, link)
	hard := filepath.Join(dir, "hard.json")
	_ = os.Link(good, hard)
	big := filepath.Join(dir, "big.json")
	_ = os.WriteFile(big, make([]byte, 200), 0o600)
	fifo := filepath.Join(dir, "fifo.json")
	_ = syscall.Mkfifo(fifo, 0o600)
	for name, path := range map[string]string{"writable by others": wide, "a link": link, "two links": hard, "too large": big, "a FIFO": fifo} {
		if _, err := readHandFile(path, 100); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}
