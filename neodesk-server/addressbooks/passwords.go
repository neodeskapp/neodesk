package addressbooks

import (
	"errors"
	"net/url"
	"reflect"
	"strconv"
)

// The passwords of shared books' entries are sealed with the device
// secrets' key file (crypto/devicevault), one field per book, so a sealed
// value does not open for another book or device. Both the server's API
// and the console's client API serve them, so both seal and open here.

// MaxPasswordLen is the longest password an entry stores.
const MaxPasswordLen = 128

// ErrNoVault is a password sent while the server has no key file to seal
// it with.
var ErrNoVault = errors.New("the server cannot store passwords")

// Vault seals and opens values with the device secrets' key file;
// *devicevault.Vault is one.
type Vault interface {
	Seal(deviceID, field, value string) (nonce, ciphertext string, err error)
	Open(deviceID, field, nonce, ciphertext, keyID string) (string, error)
}

// keyID names the key a value was sealed with (devicevault.KeyID).
const keyID = "s1"

// WithVault returns the service with the key file that seals entry
// passwords; nil (or a nil vault) stores none.
func (s *Service) WithVault(v Vault) *Service {
	if s == nil {
		return nil
	}
	out := *s
	out.vault = v
	return &out
}

func field(guid string) string { return "shared-ab:" + guid }

// SealEntryPassword moves the password of an entry an app sent for a
// shared book into its sealed field: an empty password removes it. The
// hash of a password typed on a computer stays with that computer, and a
// sealed field an app sent is dropped.
func (s *Service) SealEntryPassword(guid string, p map[string]any) error {
	delete(p, "hash")
	delete(p, SealedKey)
	pw, has := p["password"]
	if !has {
		return nil
	}
	delete(p, "password")
	plain, _ := pw.(string)
	if plain == "" {
		p[SealedKey] = nil
		return nil
	}
	if len(plain) > MaxPasswordLen {
		return ErrInvalidEntry
	}
	if s.vault == nil || isNilVault(s.vault) {
		return ErrNoVault
	}
	nonce, ciphertext, err := s.vault.Seal(PeerID(p), field(guid), plain)
	if err != nil {
		return err
	}
	p[SealedKey] = map[string]any{"nonce": nonce, "ciphertext": ciphertext, "key": keyID}
	return nil
}

// OpenEntryPassword opens the sealed password of a shared book's entry.
func (s *Service) OpenEntryPassword(guid, peerID string, sealed map[string]any) (string, error) {
	if s.vault == nil || isNilVault(s.vault) {
		return "", ErrNoVault
	}
	nonce, _ := sealed["nonce"].(string)
	ciphertext, _ := sealed["ciphertext"].(string)
	key, _ := sealed["key"].(string)
	return s.vault.Open(peerID, field(guid), nonce, ciphertext, key)
}

// EntriesFor are a shared book's entries as a caller gets them: without
// the sealed passwords and hashes, with the password opened where
// mayConnect is set and visible says the caller sees the device.
func (s *Service) EntriesFor(book *Shared, mayConnect bool, visible func(id string) bool) []map[string]any {
	peers := Parse(book.Data).Peers()
	for _, p := range peers {
		sealed, _ := p[SealedKey].(map[string]any)
		delete(p, SealedKey)
		delete(p, "password")
		delete(p, "hash")
		if sealed == nil || !mayConnect {
			continue
		}
		id := PeerID(p)
		if visible != nil && !visible(id) {
			continue
		}
		if plain, err := s.OpenEntryPassword(book.GUID, id, sealed); err == nil && plain != "" {
			p["password"] = plain
		}
	}
	return peers
}

// Page is the slice of n items the query's current (from 1) and pageSize
// (100 by default, at most 1000) ask for.
func Page(q url.Values, n int) (from, to int) {
	current, err := strconv.Atoi(q.Get("current"))
	if err != nil || current < 1 {
		current = 1
	}
	size, err := strconv.Atoi(q.Get("pageSize"))
	if err != nil || size < 1 {
		size = 100
	}
	if size > 1000 {
		size = 1000
	}
	from = (current - 1) * size
	if from > n || from < 0 {
		from = n
	}
	to = from + size
	if to > n {
		to = n
	}
	return from, to
}

// isNilVault reports a Vault that is a nil pointer.
func isNilVault(v Vault) bool {
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}
