package wazuh

import (
	"context"
	"strings"
)

// SetupResult is what a setup did.
type SetupResult struct {
	OK    bool        `json:"ok"`
	Steps []SetupStep `json:"steps"`
	// Error is the step that failed, "" when every step went through.
	Error string `json:"error"`
}

// SetUp creates NeoDesk's users on the connection's Wazuh server with an
// admin login that is used for this and not kept: on the API the policies,
// the role and the user of Roles, on the indexer the role, the user and
// its mapping. Each user gets a new random password, which is sealed into
// the connection; nobody sees it. A half of the login that is empty
// leaves that side alone. Running it again repairs the roles and gives
// the users new passwords.
func (s *Service) SetUp(ctx context.Context, id string, admin AdminLogin) (*SetupResult, []string, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	admin.APIUser, admin.IndexerUser = strings.TrimSpace(admin.APIUser), strings.TrimSpace(admin.IndexerUser)
	if admin.APIUser == "" && admin.IndexerUser == "" {
		return nil, nil, invalid("api_user", "Give the admin login of Wazuh's API, of its indexer, or both.")
	}
	if admin.APIUser != "" && admin.APIPassword == "" {
		return nil, nil, invalid("api_password", "The API admin's password is required.")
	}
	if admin.IndexerUser != "" && admin.IndexerPassword == "" {
		return nil, nil, invalid("indexer_password", "The indexer admin's password is required.")
	}
	if admin.IndexerUser != "" && c.IndexerURL == "" {
		return nil, nil, invalid("indexer_url", "The connection has no indexer address.")
	}
	// NeoDesk's users are never a stock user nor the admin itself: the
	// setup would take the admin's password away
	for _, u := range []struct{ field, user, admin string }{
		{"api_user", c.APIUser, admin.APIUser}, {"indexer_user", c.IndexerUser, admin.IndexerUser},
	} {
		if u.admin == "" {
			continue
		}
		if reservedUsers[u.user] || strings.EqualFold(u.user, u.admin) {
			return nil, nil, invalid(u.field, "NeoDesk's user "+u.user+" is one of Wazuh's own users: give the connection a user of its own (neodesk) before the setup.")
		}
	}
	client, err := s.Client(c)
	if err != nil {
		return nil, nil, err
	}
	users := Users{APIUser: c.APIUser, IndexerUser: c.IndexerUser}
	if admin.APIUser != "" {
		if users.APIPassword, err = password(); err != nil {
			return nil, nil, err
		}
	}
	if admin.IndexerUser != "" {
		if users.IndexerPassword, err = password(); err != nil {
			return nil, nil, err
		}
	}
	// The version picks the role; before a test the role of the newest
	// version the client knows
	version, _ := ParseVersion(c.Version)
	steps, setupErr := client.SetUp(ctx, version, admin, users)
	res := &SetupResult{OK: setupErr == nil, Steps: steps}
	if steps == nil {
		res.Steps = []SetupStep{}
	}
	if setupErr != nil {
		res.Error = setupErr.Error()
	}
	// A user whose password Wazuh took is stored with it, also when a
	// later step failed
	in := Input{}
	var changed []string
	if userDone(steps, TargetAPI, "user "+users.APIUser) {
		in.APIPassword = &users.APIPassword
	}
	if userDone(steps, TargetIndexer, "user "+users.IndexerUser) {
		in.IndexerPassword = &users.IndexerPassword
	}
	if in.APIPassword != nil || in.IndexerPassword != nil {
		_, changed, err = s.Update(ctx, c.ID, in)
		if err != nil {
			return res, nil, err
		}
	}
	return res, changed, nil
}

func userDone(steps []SetupStep, target, what string) bool {
	for _, st := range steps {
		if st.Target == target && st.What == what && st.Error == "" && (st.Done == "created" || st.Done == "updated") {
			return true
		}
	}
	return false
}
