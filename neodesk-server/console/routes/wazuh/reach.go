package wazuh

// What an account may reach of Wazuh. Every route of this package asks
// Reach.Allow, with the organization it acts in, the permission it
// needs and the device it touches, the shape of tenant.Authorizer's
// request. The console has no tenant actor for a session yet, and the
// tenant ownership is not active on an ordinary install, so Allow's body
// uses what the console has today for an account's organizations:
//
//   - A server-level role (super admin, admin, server admin, global
//     admin) acts server-wide, unless the request came with an API token
//     that isn't full (the rule of device fields' AllOrgs).
//   - Any other account reaches the organizations it is a member of
//     (org_users), as the organizations page and the fleet's routes
//     hold it; with none, it reaches the devices of no organization,
//     which is what the default organization of the tenant migration
//     will hold.
//
// A connection of the server is the platform's: only a server-wide
// account sees or uses it. A connection of an organization is seen and
// used by the accounts that reach the organization. A connection the
// account may not see answers 404, as one that is not there.
//
// When the tenant authorizer serves console sessions, Allow's body
// becomes a call of tenant.Authorizer.Within with the same request; no
// route changes.

import (
	"context"
	"net/http"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/session"
	core "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh"
)

// Reach is what one request's account may reach.
type Reach struct {
	d    *kit.Deps
	user *session.User
	has  func(string) bool
	// all is a server-wide account.
	all bool
	// orgs are the organizations the account is a member of.
	orgs map[string]bool
}

// Request is what a route asks: its organization, or the whole server,
// the permission it needs and the device it touches.
type Request struct {
	// Platform is an act on the whole server: a connection of the server,
	// or a new one.
	Platform bool
	// OrgID is the organization acted in. "" without Platform is the
	// devices of no organization.
	OrgID string
	// Permission is the one the route needs.
	Permission string
	// DeviceID, when set, must be a device of OrgID.
	DeviceID string
}

// ReachOf reads what the request's account may reach.
func ReachOf(d *kit.Deps, r *http.Request) *Reach {
	x := &Reach{d: d, user: kit.User(r), has: func(p string) bool { return kit.HasPermission(r, p) }}
	if x.user == nil {
		return x
	}
	x.all = auth.IsServerLevel(x.user.Role) && kit.RoleTrusted(r)
	if !x.all && d.Store != nil {
		x.orgs, _ = devicefields.Memberships(r.Context(), d.Store, x.user.ID, x.user.Username)
	}
	return x
}

// ServerWide reports whether the account acts on the whole server.
func (x *Reach) ServerWide() bool { return x != nil && x.user != nil && x.all }

// Allow is the one check of every Wazuh route.
func (x *Reach) Allow(ctx context.Context, req Request) bool {
	if x == nil || x.user == nil || req.Permission == "" || !x.has(req.Permission) {
		return false
	}
	switch {
	case x.all:
	case req.Platform:
		return false
	case req.OrgID == "":
		if len(x.orgs) > 0 {
			return false
		}
	case !x.orgs[req.OrgID]:
		return false
	}
	if req.Platform || req.DeviceID == "" {
		return true
	}
	if x.d.Wazuh == nil {
		return false
	}
	return x.d.Wazuh.OrgOfDevice(ctx, req.DeviceID) == req.OrgID
}

// Orgs lists the organizations the account reaches, nil for every one.
func (x *Reach) Orgs() map[string]bool {
	if x.ServerWide() {
		return nil
	}
	out := map[string]bool{}
	for id, ok := range x.orgs {
		if ok {
			out[id] = true
		}
	}
	return out
}

// requestOf is the request of a connection: its organization, or the
// whole server for a connection of the server.
func requestOf(c *core.Connection, permission string) Request {
	if c.Scope == core.ScopeServer {
		return Request{Platform: true, Permission: permission}
	}
	return Request{OrgID: c.OrgID, Permission: permission}
}

// Connection reports whether the account may see and use the connection
// with the permission.
func (x *Reach) Connection(ctx context.Context, c *core.Connection, permission string) bool {
	return c != nil && x.Allow(ctx, requestOf(c, permission))
}

// Device reports whether the device is the account's: of an organization
// it reaches (of none, for an account in none). What came to the device
// through any connection whose link holds is then the account's to read.
func (x *Reach) Device(ctx context.Context, id, permission string) bool {
	if x.d.Wazuh == nil {
		return false
	}
	return x.Allow(ctx, Request{OrgID: x.d.Wazuh.OrgOfDevice(ctx, id), Permission: permission, DeviceID: id})
}

// devices narrows a set of device ids to the account's: the same rule as
// Device, read once for the whole set.
func (x *Reach) devices(ctx context.Context, ids []string, permission string) []string {
	if x.ServerWide() {
		return ids
	}
	if x.d.Wazuh == nil || x.user == nil || !x.has(permission) {
		return []string{}
	}
	orgs := x.d.Wazuh.OrgsOfDevices(ctx)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		org := orgs[id]
		if (org == "" && len(x.orgs) == 0) || (org != "" && x.orgs[org]) {
			out = append(out, id)
		}
	}
	return out
}

// OwnDevices narrows device ids to the account's own (Reach.Device), for
// route groups outside this package that show Wazuh data of devices.
func OwnDevices(d *kit.Deps, r *http.Request, ids []string, permission string) []string {
	return ReachOf(d, r).devices(r.Context(), ids, permission)
}
