package authn

import (
	"context"
	"fmt"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
)

// Who must sign in with a second factor. Three rules, any of which
// requires it:
//
//   - the server-wide switch (RequireTwoFactorKey), for local accounts;
//   - the account's own rule (AccountPolicy.TwoFactorRequired);
//   - the rule by role and organization (auth.TwoFactorPolicyKey), for
//     local, directory and single sign-on accounts alike, unless the
//     admin trusts the identity provider of the sign-in to ask for a
//     second factor itself.
//
// An account meets it with the authenticator app or a passkey. One that
// has neither sets one up during the sign-in.

// TwoFactorPolicy reads the rule by role and organization.
func (s *Service) TwoFactorPolicy(ctx context.Context) (auth.TwoFactorPolicy, error) {
	v, err := s.configValue(ctx, auth.TwoFactorPolicyKey)
	if err != nil {
		return auth.TwoFactorPolicy{}, err
	}
	return auth.ParseTwoFactorPolicy(v), nil
}

// noOrganizations reports an error of a database without the
// organizations' tables or their link to accounts: nobody is a member.
func noOrganizations(err error) bool {
	text := err.Error()
	return strings.Contains(text, "no such table") || strings.Contains(text, "no such column") || strings.Contains(text, "does not exist")
}

// OrganizationsOf returns the ids of the organizations the account is a
// member of.
func (s *Service) OrganizationsOf(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT org_id FROM org_users WHERE server_user_id = ?`, userID)
	if err != nil {
		if noOrganizations(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read the organizations of user %d: %w", userID, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Memberships returns the organizations of every account that is a
// member of one, for a list of accounts.
func (s *Service) Memberships(ctx context.Context) (map[int64][]string, error) {
	out := map[int64][]string{}
	rows, err := s.db.Query(ctx, `SELECT server_user_id, org_id FROM org_users WHERE server_user_id > 0`)
	if err != nil {
		if noOrganizations(err) {
			return out, nil
		}
		return nil, fmt.Errorf("read the organization members: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var org string
		if err := rows.Scan(&id, &org); err != nil {
			return nil, err
		}
		out[id] = append(out[id], org)
	}
	return out, rows.Err()
}

// OrganizationNames returns the name of each organization, by id.
func (s *Service) OrganizationNames(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	rows, err := s.db.Query(ctx, `SELECT id, name FROM organizations`)
	if err != nil {
		if noOrganizations(err) {
			return out, nil
		}
		return nil, fmt.Errorf("read the organizations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// TwoFactorRules is what decides whether two-factor sign-in is required,
// read once for many accounts.
type TwoFactorRules struct {
	// Everyone is the server-wide switch for local accounts.
	Everyone bool
	// Policy is the rule by role and organization.
	Policy auth.TwoFactorPolicy
	// Accounts are the accounts' own rules, Members the organizations of
	// each account.
	Accounts map[int64]AccountPolicy
	Members  map[int64][]string
}

// ReadTwoFactorRules reads every rule, for a list of accounts.
func (s *Service) ReadTwoFactorRules(ctx context.Context) (TwoFactorRules, error) {
	var r TwoFactorRules
	var err error
	if r.Everyone, err = s.TwoFactorRequired(ctx); err != nil {
		return r, err
	}
	if r.Policy, err = s.TwoFactorPolicy(ctx); err != nil {
		return r, err
	}
	if r.Accounts, err = s.AccountPolicies(ctx); err != nil {
		return r, err
	}
	if !r.Policy.Empty() {
		if r.Members, err = s.Memberships(ctx); err != nil {
			return r, err
		}
	}
	return r, nil
}

// DueFor reports whether the rules require two-factor sign-in of an
// account by its id, role and provider, whichever way it signs in: an
// account made by SCIM counts as signing in with an identity provider
// that is not trusted unless OIDC and SAML both are.
func (r TwoFactorRules) DueFor(userID int64, role, provider string) bool {
	if r.Accounts[userID].TwoFactorRequired {
		return true
	}
	if auth.SignInMethodOf(provider) == auth.SignInLocal && r.Everyone {
		return true
	}
	return r.Policy.RequiresOfProvider(role, r.Members[userID], provider)
}

// twoFactorRequiredOf reports whether the account must give a second
// factor of NeoDesk when it signs in by method (auth.SignInLocal,
// SignInLDAP, SignInOIDC, SignInSAML).
func (s *Service) twoFactorRequiredOf(ctx context.Context, user *Account, method string) (bool, error) {
	policy, err := s.AccountPolicy(ctx, user.ID.V)
	if err != nil || policy.TwoFactorRequired {
		return policy.TwoFactorRequired, err
	}
	if method == auth.SignInLocal {
		if everyone, err := s.TwoFactorRequired(ctx); err != nil || everyone {
			return everyone, err
		}
	}
	rule, err := s.TwoFactorPolicy(ctx)
	if err != nil || rule.Empty() {
		return false, err
	}
	orgs, err := s.OrganizationsOf(ctx, user.ID.V)
	if err != nil {
		return false, err
	}
	return rule.RequiresOf(user.Role.String, orgs, method), nil
}

// TwoFactorRequiredOf reports whether the account must give a second
// factor of NeoDesk when it signs in by method.
func (s *Service) TwoFactorRequiredOf(ctx context.Context, userID int64, method string) (bool, error) {
	user, err := getUserByID(ctx, s.db, userID)
	if err != nil || user == nil {
		return false, err
	}
	return s.twoFactorRequiredOf(ctx, user, method)
}

// signInMethodOfAccount is how the account signs in with a password:
// auth.SignInLocal or auth.SignInLDAP (other accounts have none).
func signInMethodOfAccount(user *Account) string {
	if normalizeAuthProvider(user.AuthProvider.String) == providerLDAP {
		return auth.SignInLDAP
	}
	return auth.SignInLocal
}
