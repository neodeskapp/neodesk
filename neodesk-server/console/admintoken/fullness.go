package admintoken

import (
	"context"
	"fmt"
	"slices"
)

// PermissionsAfter360 are the permissions that came after version 3.6.0,
// whose permission list a token made then could not name: personal data,
// recordings, device passwords, the terminal of a server without a
// desktop, device fields and the check of the audit log.
var PermissionsAfter360 = []string{
	"user.personal_data",
	"recording.view", "recording.download", "recording.delete", "recording.manage", "recording.hold",
	"device.password_set", "device.password_use", "device.password_view",
	"device.shell",
	"device.fields_edit", "device.fields_restricted",
	"audit.verify",
}

// AccountHolds returns what an account holds now: holds reports whether
// it has a permission. An account that is gone answers a holds that
// reports nothing. An error leaves the account's tokens unmarked.
type AccountHolds func(ctx context.Context, userID int64) (holds func(string) bool, err error)

// DecideFullness marks the tokens made before tokens were marked full or
// not (Token.Full), once: a token is full when it carries every
// permission of known its account holds now, leaving out
// PermissionsAfter360, which it could not be given. A SCIM token, a token
// of an account that is gone or holds none of known, and a token the
// account's permissions cannot be looked up for are not full; the last
// stays unmarked and is decided at the next start. It answers how many
// tokens it marked full.
func (s *Service) DecideFullness(ctx context.Context, accountHolds AccountHolds, known []string) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT `+columns+from+` WHERE t.full_access IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("read undecided tokens: %w", err)
	}
	var tokens []*Token
	for rows.Next() {
		tok, err := scanToken(rows, nil)
		if err != nil {
			rows.Close()
			return 0, err
		}
		tokens = append(tokens, tok)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	marked := 0
	var failed error
	for _, tok := range tokens {
		full := false
		if tok.Scope == "" {
			holds, err := accountHolds(ctx, tok.UserID)
			if err != nil {
				failed = fmt.Errorf("token %s: the permissions of its account: %w", tok.ID, err)
				continue
			}
			full = heldBefore360(tok.Permissions, known, holds)
		}
		if _, err := s.db.Exec(ctx, `UPDATE admin_tokens SET full_access = ? WHERE public_id = ? AND full_access IS NULL`, s.flag(full), tok.ID); err != nil {
			return marked, fmt.Errorf("mark token %s: %w", tok.ID, err)
		}
		if full {
			marked++
		}
	}
	return marked, failed
}

// heldBefore360 reports whether permissions has every permission of known
// that holds reports, apart from PermissionsAfter360, and holds reports
// at least one.
func heldBefore360(permissions, known []string, holds func(string) bool) bool {
	any := false
	for _, p := range known {
		if slices.Contains(PermissionsAfter360, p) || !holds(p) {
			continue
		}
		any = true
		if !slices.Contains(permissions, p) {
			return false
		}
	}
	return any
}
