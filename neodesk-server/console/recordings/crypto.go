package recordings

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// KeyFileName is the name of the recordings key beside the database. It
// is not the device vault key and not in the normal backup: a restore on
// another server needs this file copied by hand to read the recordings.
const KeyFileName = "recordings.key"

// pieceMagic starts every encrypted piece: "NDRC" and the format version.
var pieceMagic = []byte{'N', 'D', 'R', 'C', 1}

const nonceSize = 12

// ErrWrongKey is a piece the key can't open: another server's key, or a
// piece that was changed on the storage.
var ErrWrongKey = errors.New("recordings: the piece can't be opened with this server's recordings key")

// Key is the recordings key: AES-256-GCM, one random nonce per piece, the
// recording's ID and the piece's name as additional data, so a piece
// can't be moved to another place or another recording unnoticed.
type Key struct {
	aead cipher.AEAD
	// ID names the key without giving it away: the first 16 hex digits of
	// its SHA-256. Each recording keeps the ID of the key that sealed it.
	ID string
}

// NewKey makes a Key of 32 bytes.
func NewKey(raw []byte) (*Key, error) {
	if len(raw) != 32 {
		return nil, fmt.Errorf("recordings: the key has %d bytes, it needs 32", len(raw))
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &Key{aead: aead, ID: hex.EncodeToString(sum[:8])}, nil
}

// LoadOrCreateKey reads the key file at path, or makes one (mode 0600)
// when there is none. The file holds the key in base64 on one line.
func LoadOrCreateKey(path string) (*Key, error) {
	key, err := readKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("recordings: make the folder of %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			// another instance made it first
			return LoadOrCreateKey(path)
		}
		return nil, fmt.Errorf("recordings: write %s: %w", path, err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n"); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("recordings: write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return NewKey(raw)
}

func readKey(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("recordings: read %s: %w", path, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("recordings: read %s: %w", path, err)
	}
	return NewKey(raw)
}

func additional(recordingID, name string) []byte {
	return []byte(recordingID + "\x00" + name)
}

// Seal encrypts one piece of a recording.
func (k *Key) Seal(recordingID, name string, plain []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(pieceMagic)+nonceSize+len(plain)+k.aead.Overhead())
	out = append(out, pieceMagic...)
	out = append(out, nonce...)
	return k.aead.Seal(out, nonce, plain, additional(recordingID, name)), nil
}

// Open decrypts a piece Seal made for the same recording and name.
func (k *Key) Open(recordingID, name string, sealed []byte) ([]byte, error) {
	head := len(pieceMagic) + nonceSize
	if len(sealed) < head+k.aead.Overhead() || string(sealed[:len(pieceMagic)]) != string(pieceMagic) {
		return nil, ErrWrongKey
	}
	plain, err := k.aead.Open(nil, sealed[len(pieceMagic):head], sealed[head:], additional(recordingID, name))
	if err != nil {
		return nil, ErrWrongKey
	}
	return plain, nil
}

// SealText encrypts a setting (the S3 secret) for server_config.
func (k *Key) SealText(name, plain string) (string, error) {
	sealed, err := k.Seal("setting", name, []byte(plain))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// OpenText decrypts what SealText made.
func (k *Key) OpenText(name, sealed string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", ErrWrongKey
	}
	plain, err := k.Open("setting", name, raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
