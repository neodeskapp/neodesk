package settings

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/authn"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/jsreq"
)

// Settings, Sign-in, two-factor sign-in. Two rules, both kept by the
// server in its configuration:
//
//   - required: the switch that makes it mandatory for every local
//     account (authn.RequireTwoFactorKey);
//   - roles and organizations: the rule that makes it mandatory for the
//     accounts of those roles and the members of those organizations,
//     local, directory (LDAP) and single sign-on (OIDC, SAML) accounts
//     alike (auth.TwoFactorPolicyKey). An account of a directory or
//     single sign-on meets it with a second factor of NeoDesk, unless its
//     identity provider is in trusted_providers: the admin trusts it to
//     ask for a second factor itself.

type twoFactorData struct {
	Required         bool     `json:"required"`
	Roles            []string `json:"roles"`
	Organizations    []string `json:"organizations"`
	TrustedProviders []string `json:"trusted_providers"`
	// OrganizationChoices are the organizations the rule can name, by
	// name.
	OrganizationChoices []organizationChoice `json:"organization_choices"`
}

type organizationChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// twoFactorPolicy reads the saved rule by role and organization.
func (g *general) twoFactorPolicy(r *http.Request) auth.TwoFactorPolicy {
	text, _ := sessionConfig(g.d.GoAPI.GetConfig(r.Context(), auth.TwoFactorPolicyKey)).(string)
	return auth.ParseTwoFactorPolicy(text)
}

// organizationNames are the organizations by id; none without the
// service.
func (g *general) organizationNames(r *http.Request) (map[string]string, error) {
	if g.d.Authn == nil {
		return map[string]string{}, nil
	}
	return g.d.Authn.OrganizationNames(r.Context())
}

// getTwoFactor answers GET /api/settings/two-factor: whether every local
// account must have two-factor sign-in, and the rule by role and
// organization with the organizations it can name. An organization that
// was deleted is left out of the rule's list.
func (g *general) getTwoFactor(w http.ResponseWriter, r *http.Request) {
	value := sessionConfig(g.d.GoAPI.GetConfig(r.Context(), authn.RequireTwoFactorKey))
	names, err := g.organizationNames(r)
	if err != nil {
		g.serverError(w, r, "Read two-factor settings error", err)
		return
	}
	policy := g.twoFactorPolicy(r)
	out := twoFactorData{
		Required:            parseSessionBool(value, defaultTwoFactorRequired),
		Roles:               policy.Roles,
		Organizations:       []string{},
		TrustedProviders:    policy.TrustedProviders,
		OrganizationChoices: []organizationChoice{},
	}
	for _, id := range policy.Organizations {
		if _, ok := names[id]; ok {
			out.Organizations = append(out.Organizations, id)
		}
	}
	for id, name := range names {
		out.OrganizationChoices = append(out.OrganizationChoices, organizationChoice{ID: id, Name: name})
	}
	sort.Slice(out.OrganizationChoices, func(i, j int) bool {
		a, b := strings.ToLower(out.OrganizationChoices[i].Name), strings.ToLower(out.OrganizationChoices[j].Name)
		if a != b {
			return a < b
		}
		return out.OrganizationChoices[i].ID < out.OrganizationChoices[j].ID
	})
	kit.OK(w, r, out)
}

// textList reads a body value that must be a list of texts.
func textList(v any) ([]string, bool) {
	raw, err := json.Marshal(v)
	var out []string
	if err != nil || json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, false
	}
	return out, true
}

// listWords is a list for the audit log: "none" when empty.
func listWords(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

// setTwoFactor answers PUT /api/settings/two-factor with {required?,
// roles?, organizations?, trusted_providers?}: required true makes
// two-factor sign-in mandatory for local accounts; roles and
// organizations make it mandatory for those roles' accounts and those
// organizations' members, local, directory and single sign-on accounts
// alike; trusted_providers ("oidc", "saml", "ldap") are the identity
// providers trusted to ask for a second factor themselves. The values the
// body leaves out stay as they are. Accounts without a second factor set
// one up at their next sign-in. A body with none of them, a value of the
// wrong type, a role or provider that does not exist and an organization
// that does not exist are refused. The change is noted in the audit log.
func (g *general) setTwoFactor(w http.ResponseWriter, r *http.Request) {
	body := jsreq.Body(r)
	if refuseNothingToSave(w, r, body, "required", "roles", "organizations", "trusted_providers") {
		return
	}
	invalid := func() {
		kit.FailCode(w, r, http.StatusBadRequest, kit.T(r, "settings.two_factor_policy_invalid", nil), "invalid_value")
	}
	var pairs []configPair
	var changes []string
	if v := jsreq.Prop(body, "required"); v != nil {
		required, ok := v.(bool)
		if !ok {
			invalid()
			return
		}
		pairs = append(pairs, configPair{authn.RequireTwoFactorKey, strconv.FormatBool(required)})
		changes = append(changes, "Two-factor sign-in required: "+strconv.FormatBool(required))
	}

	policy := g.twoFactorPolicy(r)
	touched := false
	if v := jsreq.Prop(body, "roles"); v != nil {
		roles, ok := textList(v)
		if !ok {
			invalid()
			return
		}
		for _, role := range roles {
			if !auth.TwoFactorRoleChoice(role) {
				invalid()
				return
			}
		}
		policy.Roles, touched = roles, true
	}
	var names map[string]string
	if v := jsreq.Prop(body, "organizations"); v != nil {
		ids, ok := textList(v)
		if !ok {
			invalid()
			return
		}
		var err error
		if names, err = g.organizationNames(r); err != nil {
			g.serverError(w, r, "Save two-factor settings error", err)
			return
		}
		for _, id := range ids {
			if _, known := names[id]; !known {
				kit.FailCode(w, r, http.StatusBadRequest, kit.T(r, "settings.two_factor_org_unknown", kit.Vars("id", id)), "unknown_organization")
				return
			}
		}
		policy.Organizations, touched = ids, true
	}
	if v := jsreq.Prop(body, "trusted_providers"); v != nil {
		providers, ok := textList(v)
		if !ok {
			invalid()
			return
		}
		for _, p := range providers {
			if !auth.TwoFactorProviderChoice(p) {
				invalid()
				return
			}
		}
		policy.TrustedProviders, touched = providers, true
	}
	if touched {
		policy = policy.Clean()
		stored, _ := json.Marshal(policy)
		pairs = append(pairs, configPair{auth.TwoFactorPolicyKey, string(stored)})
		if v := jsreq.Prop(body, "roles"); v != nil {
			changes = append(changes, "Two-factor sign-in required by role: "+listWords(policy.Roles))
		}
		if v := jsreq.Prop(body, "organizations"); v != nil {
			named := make([]string, len(policy.Organizations))
			for i, id := range policy.Organizations {
				named[i] = names[id] + " (" + id + ")"
			}
			changes = append(changes, "by organization: "+listWords(named))
		}
		if v := jsreq.Prop(body, "trusted_providers"); v != nil {
			changes = append(changes, "identity providers trusted to ask for a second factor: "+listWords(policy.TrustedProviders))
		}
	}
	if result, ok := g.setConfigs(r, pairs); !ok {
		kit.JSON(w, r, http.StatusInternalServerError, failure{Error: orText(result.Get("error"), "Failed to save two-factor settings")})
		return
	}
	if err := g.d.LogAction(r, "two_factor_policy_changed", strings.Join(changes, "; ")); err != nil {
		g.serverError(w, r, "Save two-factor settings error", err)
		return
	}
	kit.OK(w, r, nil)
}
