package recordings

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestKeySealsPerPiece: a sealed piece opens only for the same recording
// and name, and the plain bytes are not in it.
func TestKeySealsPerPiece(t *testing.T) {
	k, err := NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("the screen of reception-01")
	sealed, err := k.Seal("abcdef0123456789", "p/0", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("the sealed piece holds the plain bytes")
	}
	got, err := k.Open("abcdef0123456789", "p/0", sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %q, %v", got, err)
	}
	if _, err := k.Open("abcdef0123456789", "p/1", sealed); err != ErrWrongKey {
		t.Fatalf("a piece moved to another place opened: %v", err)
	}
	if _, err := k.Open("0000000000000000", "p/0", sealed); err != ErrWrongKey {
		t.Fatalf("a piece moved to another recording opened: %v", err)
	}
	other, _ := NewKey(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open("abcdef0123456789", "p/0", sealed); err != ErrWrongKey {
		t.Fatalf("another key opened the piece: %v", err)
	}
	if k.ID == other.ID || len(k.ID) != 16 {
		t.Fatalf("key ids %q and %q", k.ID, other.ID)
	}
}

// TestKeyFileIsMadeOnceAndKept: the first start makes the key file with
// mode 0600, every later start reads the same key.
func TestKeyFileIsMadeOnceAndKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", KeyFileName)
	a, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != b.ID {
		t.Fatalf("the second start read another key: %s, %s", a.ID, b.ID)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %v", info.Mode().Perm())
		}
	}
	if err := os.WriteFile(path, []byte("not base64!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("a broken key file was replaced instead of refused")
	}
}

// TestSignatureV4MatchesAWS: the signer gives the signature of the GET
// Object example in the AWS documentation ("Signature Calculations for
// the Authorization Header", examplebucket/test.txt with a Range).
func TestSignatureV4MatchesAWS(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signV4(req, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization\n got %s\nwant %s", got, want)
	}
}

// TestCanonicalQueryEncodes: keys and values are sorted and encoded the
// SigV4 way, slashes included.
func TestCanonicalQueryEncodes(t *testing.T) {
	got := canonicalQuery(map[string][]string{"prefix": {"rec/ab cd"}, "list-type": {"2"}, "delete": {""}})
	if want := "delete=&list-type=2&prefix=rec%2Fab%20cd"; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
	if !strings.Contains(uriEncode("a b/c", false), "a%20b/c") {
		t.Fatal(uriEncode("a b/c", false))
	}
}
