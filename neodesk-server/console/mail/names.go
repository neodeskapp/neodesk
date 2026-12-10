package mail

import (
	"context"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// tlsVerifyMember is the member of the SMTP settings that turns the check
// of the mail server's certificate on or off; before 4.0.0 it was named
// tlsVerify (docs/api-renames-4.0.0.md).
const tlsVerifyMember = "tls_verify"

// EnsureNames converts a stored SMTP configuration written before 4.0.0:
// its member tlsVerify takes the name tls_verify, in its place and with
// its value. It runs at every start and writes only a row that still has
// the old name; a row with both keeps the new one's value.
func EnsureNames(ctx context.Context, db *store.DB) error {
	text, ok, err := getSetting(ctx, db, settingKey)
	if err != nil || !ok || text == "" {
		return err
	}
	doc, err := parseJSON(text)
	if err != nil || doc.kind != kindObject {
		return nil
	}
	if _, old := doc.members["tlsVerify"]; !old {
		return nil
	}
	out := value{kind: kindObject, members: map[string]value{}}
	for _, key := range doc.keys {
		member := doc.members[key]
		if key == "tlsVerify" {
			if _, both := doc.members[tlsVerifyMember]; both {
				continue
			}
			key = tlsVerifyMember
		}
		out.set(key, member)
	}
	return setSetting(ctx, db, settingKey, string(out.appendJSON(nil)))
}
