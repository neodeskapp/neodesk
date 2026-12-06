package auditlog

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// An audit entry can name the device and the organization it is about.
// They live in audit_refs by the entry's chain number, written in the
// transaction that seals the entry, and stay outside the chain: the
// hashes cover the entry as before, so Verify checks the same and an
// entry's references can be added to later without breaking the chain.
// The integrations send them with the entry's event (device and
// organization), so a SIEM and an organization's connection can tell
// which device and customer an entry belongs to. The details stay free
// text.
//
// Only an entry written while the chain is there gets references; an
// entry written another way (the server's own writer, a database without
// the chain's columns) has none.

// Refs are the device and organization of an entry; either may be empty.
type Refs struct {
	DeviceID string
	OrgID    string
}

func (r Refs) empty() bool { return r.DeviceID == "" && r.OrgID == "" }

type refsKey struct{}

// WithRefs gives every entry written with ctx (and no references of its
// own) the device and organization: a route of one device sets them once
// for all its entries.
func WithRefs(ctx context.Context, deviceID, orgID string) context.Context {
	return context.WithValue(ctx, refsKey{}, Refs{DeviceID: strings.TrimSpace(deviceID), OrgID: strings.TrimSpace(orgID)})
}

// refsOf are the references of an entry: its own, else those of ctx, with
// the device's organization (org_devices) when only the device is known.
func refsOf(ctx context.Context, db *store.DB, e Entry) Refs {
	r := Refs{DeviceID: strings.TrimSpace(e.DeviceID), OrgID: strings.TrimSpace(e.OrgID)}
	if r.empty() {
		r, _ = ctx.Value(refsKey{}).(Refs)
	}
	if r.OrgID == "" && r.DeviceID != "" {
		var org sql.NullString
		// a console without organizations has no table: no organization
		if err := db.QueryRow(ctx, `SELECT org_id FROM org_devices WHERE device_id = ? ORDER BY org_id LIMIT 1`, r.DeviceID).Scan(&org); err == nil {
			r.OrgID = org.String
		}
	}
	return r
}

// RefsOf returns the references of the entry at chain number seq; none
// when it has none.
func RefsOf(ctx context.Context, db store.Querier, seq int64) (Refs, error) {
	var r Refs
	err := db.QueryRow(ctx, `SELECT device_id, org_id FROM audit_refs WHERE seq = ?`, seq).Scan(&r.DeviceID, &r.OrgID)
	if errors.Is(err, sql.ErrNoRows) {
		return Refs{}, nil
	}
	return r, err
}
