package relay

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// CallerSecretHash is the hex SHA-256 of a caller secret, as tickets keep
// it (Ticket.CallerSecretHash).
func CallerSecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CheckCallerSecret compares a presented caller secret with a live
// session's hash in constant time: "" when it matches, "no_secret" when
// none was presented, "wrong_secret" when it differs or the session has
// none.
func CheckCallerSecret(pair LivePair, secret string) string {
	if secret == "" {
		return "no_secret"
	}
	want := pair.CallerSecretHash
	got := CallerSecretHash(secret)
	if want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(got)) != 1 {
		return "wrong_secret"
	}
	return ""
}
