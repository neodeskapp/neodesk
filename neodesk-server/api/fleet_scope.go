package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The console holds an account to its device scope when the account
// creates or changes a fleet task or workflow. A group, tag or
// organization the task names takes in whatever it holds when the task
// runs, though, and a schedule runs without anyone signed in. So every
// run keeps to the device scope of the account that changed the task or
// workflow last, else of the one that created it: the console answers
// that scope (SetFleetScope). The devices outside it are left out, and
// the run says so.

// FleetScope answers which devices an account may reach: allowed is nil
// when the account sees every device. It answers ErrFleetAccountGone for
// a name that is no account (any more).
type FleetScope func(ctx context.Context, account string) (allowed func(deviceID string) bool, err error)

// ErrFleetAccountGone is a task's or workflow's account that no longer
// exists: none of its devices are reached.
var ErrFleetAccountGone = errors.New("no such account")

// ErrFleetAccountDisabled is an account that may not sign in, and
// ErrFleetAccountNoFleet one whose role no longer has org.manage_devices:
// their tasks and workflows reach no device either (#522).
var (
	ErrFleetAccountDisabled = errors.New("account disabled")
	ErrFleetAccountNoFleet  = errors.New("account without org.manage_devices")
)

// fleetSchedulePrefix starts the actor of a run a schedule started.
const fleetSchedulePrefix = "schedule:"

// fleetScopeWait is how long a run waits for the console's answer.
const fleetScopeWait = 30 * time.Second

type fleetScopeState struct {
	// wait says the console starts and has not given its scope yet
	wait  bool
	scope FleetScope
}

// HoldFleetSchedules makes the fleet scheduler wait for the console:
// until SetFleetScope or NoFleetScope, no scheduled task or workflow
// runs. Call it before Start on a server whose console starts after it.
func (s *Server) HoldFleetSchedules() {
	s.fleet.scope.Store(&fleetScopeState{wait: true})
}

// SetFleetScope gives the fleet runs the console's device scopes.
func (s *Server) SetFleetScope(scope FleetScope) {
	s.fleet.scope.Store(&fleetScopeState{scope: scope})
}

// FleetPermission answers whether an account, by its name, holds a
// permission now (the console's accounts and roles). token is the public
// id of the console API token the request came with, "" for none: a
// token holds only what it was given.
type FleetPermission func(ctx context.Context, account, token, perm string) (bool, error)

// SetFleetPermission names who answers an account's permissions for
// workflows' response steps; nil for nobody, which lets only API keys of
// this server use them.
func (s *Server) SetFleetPermission(fn FleetPermission) {
	if fn == nil {
		s.fleet.permission.Store(nil)
		return
	}
	s.fleet.permission.Store(&fn)
}

// fleetAccountHolds reports whether account holds perm: an API key by its
// own role (the request's, when the key made it; else the stored key's),
// any other account as the console says, with the console API token the
// request came with when the request is the account's own.
func (s *Server) fleetAccountHolds(r *http.Request, account, perm string) (bool, error) {
	if strings.HasPrefix(account, "apikey:") {
		if r != nil && getUsernameFromCtx(r) == account {
			return s.RoleHasPermission(getRoleFromCtx(r), perm)
		}
		keys, err := s.db.ListAPIKeys()
		if err != nil {
			return false, err
		}
		for _, k := range keys {
			if "apikey:"+k.Name != account {
				continue
			}
			if !k.ExpiresAt.IsZero() && k.ExpiresAt.Before(time.Now()) {
				return false, nil
			}
			return s.RoleHasPermission(k.Role, perm)
		}
		return false, nil
	}
	fn := s.fleet.permission.Load()
	if fn == nil {
		return false, nil
	}
	token := ""
	if r != nil && actorFromCtx(r) == account {
		token = tokenOf(r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), fleetScopeWait)
	defer cancel()
	return (*fn)(ctx, account, token, perm)
}

// NoFleetScope says the server runs without a console: there are no
// device scopes, and runs reach every device their targets name.
func (s *Server) NoFleetScope() {
	s.fleet.scope.Store(nil)
}

// fleetSchedulesWait reports whether the scheduler waits for the console.
func (s *Server) fleetSchedulesWait() bool {
	st := s.fleet.scope.Load()
	return st != nil && st.wait
}

// fleetAccount is the account a task or workflow runs for: the one that
// changed it last, else the one that created it. A task a workflow's
// schedule made names it as "schedule:<account>".
func fleetAccount(createdBy, updatedBy string) string {
	account := strings.TrimSpace(updatedBy)
	if account == "" {
		account = strings.TrimSpace(createdBy)
	}
	return strings.TrimPrefix(account, fleetSchedulePrefix)
}

// fleetDeviceScope is the device scope of account: allowed nil for every
// device. An API key of this server sees every device, as do all callers
// of a server without a console.
func (s *Server) fleetDeviceScope(account string) (allowed func(string) bool, err error) {
	st := s.fleet.scope.Load()
	if st == nil || strings.HasPrefix(account, "apikey:") {
		return nil, nil
	}
	if st.wait {
		return nil, errors.New("the console has not started yet")
	}
	if st.scope == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), fleetScopeWait)
	defer cancel()
	return st.scope(ctx, account)
}

// fleetOutsideScope is the scope of account for a run: the devices it
// may reach (nil for all) and the reason a device outside it is left
// out. An account that no longer exists, is disabled or may no longer
// manage devices reaches none.
func (s *Server) fleetOutsideScope(account string) (allowed func(string) bool, reason string, err error) {
	allowed, err = s.fleetDeviceScope(account)
	none := func(string) bool { return false }
	switch {
	case errors.Is(err, ErrFleetAccountGone):
		return none, fmt.Sprintf("the account %q it runs for no longer exists", account), nil
	case errors.Is(err, ErrFleetAccountDisabled):
		return none, fmt.Sprintf("the account %q it runs for is disabled", account), nil
	case errors.Is(err, ErrFleetAccountNoFleet):
		return none, fmt.Sprintf("the account %q it runs for may no longer manage devices (org.manage_devices)", account), nil
	case err != nil:
		return nil, "", fmt.Errorf("the device scope of %q cannot be read: %w", account, err)
	}
	return allowed, fmt.Sprintf("outside the device scope of %q", account), nil
}

// splitByScope parts devices into those allowed reaches and the others.
func splitByScope(devices []string, allowed func(string) bool) (in, out []string) {
	if allowed == nil {
		return devices, nil
	}
	in = make([]string, 0, len(devices))
	for _, device := range devices {
		if allowed(device) {
			in = append(in, device)
		} else {
			out = append(out, device)
		}
	}
	return in, out
}
