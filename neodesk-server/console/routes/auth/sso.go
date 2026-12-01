package auth

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
	"github.com/neodeskapp/neodesk/neodesk-server/console/session"
)

// A single sign-on (OIDC, SAML) whose account must still give a second
// factor of NeoDesk. The identity provider let the person through, but
// two-factor sign-in is required of the account (its role, its
// organization or its own rule; authn.TwoFactorRequiredOf) and the admin
// does not trust the provider to have asked for one, or the account's role
// must use a passkey. The sign-in goes on on the sign-in page, as after a
// password: the session waits for the code or passkey of an account that
// has one, for the set-up of one (the app or a passkey) otherwise, or for
// the passkey the role requires. The browser goes to /login?continue=1,
// which asks GET /api/auth/pending what is due.
//
// What only a session from single sign-on carries (the way it signed in,
// the signal server's token) is held in the waiting session (pendingSSO)
// and goes into the session the last step establishes.

// pendingSSO is the field of a waiting session that holds its single
// sign-on.
const pendingSSO = "pendingSingleSignOn"

// ssoCarry is what a single sign-on puts into the session it ends in.
type ssoCarry struct {
	// UserID is the account it signed in; another account's sign-in on
	// the same browser does not take it.
	UserID int64 `json:"userId"`
	// Method is "oidc" or "saml" (the session's authMethod).
	Method string `json:"method"`
	// GoToken is the signal server's token of an OIDC sign-in, and
	// Username and Role the values the session keeps beside it.
	GoToken  json.RawMessage `json:"goToken,omitempty"`
	Username json.RawMessage `json:"username,omitempty"`
	Role     json.RawMessage `json:"role,omitempty"`
}

// heldSSO is the single sign-on the session holds, if any.
func heldSSO(sess *session.Session) (ssoCarry, bool) {
	var carry ssoCarry
	if !sess.Get(pendingSSO, &carry) || carry.UserID == 0 || carry.Method == "" {
		return ssoCarry{}, false
	}
	return carry, true
}

// applySSO writes what the single sign-on carries into the session that
// signed its account in.
func applySSO(sess *session.Session, carry ssoCarry) {
	sess.Set("authMethod", carry.Method)
	if jsonTruthy(carry.GoToken) {
		sess.Set("goToken", carry.GoToken)
	}
	if carry.Username != nil {
		sess.Set("username", carry.Username)
	}
	if carry.Role != nil {
		sess.Set("role", carry.Role)
	}
}

// The steps a single sign-on can wait for.
const (
	ssoSecondFactor = "second_factor"
	ssoSetup        = "setup"
	ssoPasskeySetup = "passkey_setup"
)

// ssoStepDue is the step the account's single sign-on by method waits
// for before it gets a session: "" for none.
func (h *handlers) ssoStepDue(r *http.Request, userID int64, method string) (string, error) {
	ctx := r.Context()
	factors, err := h.authn.SecondFactorsOf(ctx, userID)
	if err != nil {
		return "", err
	}
	required, err := h.authn.TwoFactorRequiredOf(ctx, userID, method)
	if err != nil {
		return "", err
	}
	switch {
	case factors.Any() && (required || factors.PasskeyRequired):
		// The code or a passkey; the passkey a role requires, if missing,
		// is added after it (finishSecondFactor)
		return ssoSecondFactor, nil
	case factors.PasskeyRequired:
		return ssoPasskeySetup, nil
	case required:
		return ssoSetup, nil
	}
	return "", nil
}

// holdSSO puts the account of a single sign-on into a new session that
// waits for the step, and sends the browser to the sign-in page, which
// goes on from there. returnTo is where the page goes once it is done.
func (h *handlers) holdSSO(w http.ResponseWriter, r *http.Request, who account, meta session.Meta, step string, carry ssoCarry, returnTo string) error {
	sess := kit.Session(r)
	if err := sess.Regenerate(); err != nil {
		return err
	}
	// The keep* helpers carry the single sign-on over their own new session
	sess.Set(pendingSSO, carry)
	user := sessionUser{ID: who.ID, Username: who.Username, Role: who.Role, PreferredLanguage: who.PreferredLanguage}
	switch step {
	case ssoSecondFactor:
		sess.Set(pendingUserID, who.ID)
		sess.Set(pendingUser, user)
		sess.Set(pendingMeta, meta)
		sess.Set(pendingSince, h.now().UnixMilli())
	case ssoPasskeySetup:
		if err := h.keepForPasskeySetup(sess, who, meta); err != nil {
			return err
		}
	default:
		if err := h.keepForSetup(sess, who.ID, user, meta); err != nil {
			return err
		}
	}
	name := map[string]string{auth.SignInOIDC: "OIDC", auth.SignInSAML: "SAML"}[carry.Method]
	details := map[string]string{
		ssoSecondFactor: "second factor due",
		ssoSetup:        "two-factor sign-in required, set-up due",
		ssoPasskeySetup: "passkey required, set-up due",
	}[step]
	if err := h.audit(r, who.id, "login_second_factor", "Single sign-on ("+name+") accepted, "+details+"; ip="+meta.IP); err != nil {
		h.log.Warn("Audit entry of a sign-in step failed:", err)
	}
	target := "/login?continue=1"
	if returnTo != "" && returnTo != "/" {
		target += "&return=" + url.QueryEscape(returnTo)
	}
	kit.Redirect(w, r, target)
	return nil
}

// pendingAnswer is the answer of GET /api/auth/pending: what a step of the
// password sign-in would have answered.
type pendingAnswer struct {
	Success                bool     `json:"success"`
	TOTPRequired           bool     `json:"totpRequired,omitempty"`
	TOTPSetupRequired      bool     `json:"totpSetupRequired,omitempty"`
	PasskeySetupRequired   bool     `json:"passkeySetupRequired,omitempty"`
	PasswordChangeRequired bool     `json:"passwordChangeRequired,omitempty"`
	Methods                []string `json:"methods,omitempty"`
	// SingleSignOn names the provider of a sign-in that started there:
	// "oidc" or "saml".
	SingleSignOn string `json:"singleSignOn,omitempty"`
}

// pending answers GET /api/auth/pending: the step the session's sign-in
// waits for, so the sign-in page can go on after a single sign-on (or a
// reload). A session that waits for nothing, or whose wait is over,
// answers 400 like the steps themselves.
func (h *handlers) pending(w http.ResponseWriter, r *http.Request) {
	sess := kit.Session(r)
	out := pendingAnswer{Success: true}
	if carry, ok := heldSSO(sess); ok {
		out.SingleSignOn = carry.Method
	}
	if who, ok := h.pendingSecondFactor(sess); ok {
		factors, err := h.authn.SecondFactorsOf(r.Context(), who.id)
		if err != nil {
			h.serverError(w, r, "Pending sign-in error:", err)
			return
		}
		out.TOTPRequired, out.Methods = true, factors.Methods()
		kit.JSON(w, r, http.StatusOK, out)
		return
	}
	if _, ok := h.pendingPasskeySetup(sess); ok {
		out.PasskeySetupRequired = true
		kit.JSON(w, r, http.StatusOK, out)
		return
	}
	if _, ok := h.pendingSetup(sess); ok {
		out.TOTPSetupRequired = true
		kit.JSON(w, r, http.StatusOK, out)
		return
	}
	if _, ok := h.pendingChange(sess); ok {
		out.PasswordChangeRequired = true
		kit.JSON(w, r, http.StatusOK, out)
		return
	}
	kit.Fail(w, r, http.StatusBadRequest, kit.T(r, "auth.totp_session_expired", nil))
}
