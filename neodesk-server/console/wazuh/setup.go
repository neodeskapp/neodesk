package wazuh

import (
	"context"
	"errors"
	"strings"
	"time"
)

// A setup claims its connection for setupClaim and works for at most
// setupDeadline, on a context of its own: a request that is cancelled
// half way doesn't leave Wazuh with a password NeoDesk never stored.
const (
	setupDeadline = 2 * time.Minute
	setupClaim    = setupDeadline + time.Minute
)

// SetupResult is what a setup did.
type SetupResult struct {
	OK    bool        `json:"ok"`
	Steps []SetupStep `json:"steps"`
	// Error is why it stopped, "" when every step went through.
	Error string `json:"error"`
	// Collision is true when it stopped before writing anything because
	// an object of the connection's names belongs to someone else.
	Collision bool `json:"collision"`
}

// SetUp makes NeoDesk's users for the connection on its Wazuh server
// with an admin login that is used for this and kept nowhere: on the API
// the policies, the role and the user, on the indexer the role, the user
// and its mapping, all named neodesk-<suffix> with a suffix of the
// connection's own. Each user gets a new random password, sealed into the
// connection as soon as Wazuh took it. A half of the login that is empty
// leaves that side alone. Running it again repairs exactly the objects
// it recorded; an object of the same name that it did not make stops it
// before the first write.
//
// The error is for a setup that could not start (not found, refused
// settings, busy, no key); once it started, the result tells how it
// went.
func (s *Service) SetUp(ctx context.Context, id string, admin AdminLogin) (*SetupResult, error) {
	admin.APIUser, admin.IndexerUser = strings.TrimSpace(admin.APIUser), strings.TrimSpace(admin.IndexerUser)
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, err
	}
	switch {
	case admin.Empty():
		return nil, invalid("api_user", "Give the admin login of Wazuh's API, of its indexer, or both.")
	case admin.APIUser != "" && admin.APIPassword == "":
		return nil, invalid("api_password", "The API admin's password is required.")
	case admin.IndexerUser != "" && admin.IndexerPassword == "":
		return nil, invalid("indexer_password", "The indexer admin's password is required.")
	case admin.IndexerUser != "" && c.IndexerURL == "":
		return nil, invalid("indexer_url", "The connection has no indexer address.")
	}

	now := s.o.Now()
	claim := now.Add(setupClaim).UnixMilli()
	if err := claimSetup(ctx, s.o.DB, id, now.UnixMilli(), claim); err != nil {
		return nil, ErrBusy
	}
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupDeadline)
	defer cancel()
	defer releaseSetup(work, s.o.DB, id, claim)
	// The row as the claim found it
	if c, err = loadConnection(work, s.o.DB, id); err != nil {
		return nil, err
	}

	// Seal both passwords before anything is written to Wazuh: a server
	// that can't store secrets stops here
	plan := SetupPlan{Owned: c.Owned}
	plan.Version, _ = ParseVersion(c.Version)
	var apiSealed, indexerSealed string
	if admin.APIUser != "" {
		if plan.APIPassword, err = password(); err != nil {
			return nil, err
		}
		if apiSealed, err = s.seal(c, "api_password", plan.APIPassword); err != nil {
			return nil, err
		}
	}
	if admin.IndexerUser != "" {
		if plan.IndexerPassword, err = password(); err != nil {
			return nil, err
		}
		if indexerSealed, err = s.seal(c, "indexer_password", plan.IndexerPassword); err != nil {
			return nil, err
		}
	}
	if c.SetupSuffix == "" {
		if c.SetupSuffix, err = newSuffix(); err != nil {
			return nil, err
		}
		if err := saveSetup(work, s.o.DB, c, s.o.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	plan.Suffix = c.SetupSuffix
	cl, err := s.privateClient(c)
	if err != nil {
		return nil, err
	}

	record := func(owned Owned, user *SetupUser) error {
		c.Owned = owned
		if user != nil {
			switch user.Target {
			case TargetAPI:
				c.APIUser, c.APIPasswordSealed = user.Name, apiSealed
			case TargetIndexer:
				c.IndexerUser, c.IndexerPasswordSealed = user.Name, indexerSealed
			}
		}
		return saveSetup(work, s.o.DB, c, s.o.Now().UnixMilli())
	}
	steps, err := cl.SetUp(work, admin, plan, record)
	res := &SetupResult{OK: err == nil, Steps: steps}
	if res.Steps == nil {
		res.Steps = []SetupStep{}
	}
	if err != nil {
		res.Error = err.Error()
		res.Collision = errors.Is(err, ErrCollision)
	}
	return res, nil
}
