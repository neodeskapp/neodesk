package passkeys

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// CeremonyLifetime is how long the browser has between asking for the
// options and sending the passkey's answer.
const CeremonyLifetime = 5 * time.Minute

// What a ceremony is for. The routes keep the purpose with the challenge,
// so an answer made for one purpose is not taken for another.
const (
	// PurposeRegister adds a passkey to the account.
	PurposeRegister = "register"
	// PurposeSignIn signs in without a user name or password.
	PurposeSignIn = "signin"
	// PurposeSecondFactor is the second step after the password.
	PurposeSecondFactor = "second"
	// PurposeConfirm confirms a signed-in person before a sensitive
	// action, where a code of the authenticator app is asked otherwise.
	PurposeConfirm = "confirm"
)

// ErrCeremony is an answer of the browser that does not pass: a wrong
// origin or relying party, a challenge that is not the one handed out, a
// bad signature, a passkey of another account, user verification missing
// where it is required, or an expired ceremony. The routes answer all of
// them the same and log the detail.
var ErrCeremony = errors.New("passkey ceremony failed")

// ErrUnavailable is a console address passkeys can't work at: an IP
// address, or a page that is neither HTTPS nor on this machine. Browsers
// offer passkeys only on a secure page with a host name.
var ErrUnavailable = errors.New("passkeys need a host name and HTTPS")

// RP is the relying party of a ceremony: the domain passkeys are bound to
// and the origin of the console page that runs it.
type RP struct {
	// ID is the host name passkeys are made for.
	ID string
	// Origin is scheme, host and port of the console page.
	Origin string
	// Name is what the browser shows as the site's name.
	Name string
}

// RelyingParty returns the relying party for a console page at origin
// (scheme://host[:port]). configured is the console's address when an
// admin set one (Console address, PANEL_PUBLIC_URL, PUBLIC_URL): passkeys
// are then bound to its host, and a page at another host can't use them.
// Without one they are bound to the host of the page itself. An IP
// address, and plain HTTP on any host but this machine, give
// ErrUnavailable.
func RelyingParty(origin, configured, name string) (RP, error) {
	page, err := url.Parse(origin)
	if err != nil || page.Host == "" || (page.Scheme != "https" && page.Scheme != "http") {
		return RP{}, ErrUnavailable
	}
	host := strings.ToLower(page.Hostname())
	if host == "" || net.ParseIP(host) != nil {
		return RP{}, ErrUnavailable
	}
	if page.Scheme == "http" && host != "localhost" && !strings.HasSuffix(host, ".localhost") {
		return RP{}, ErrUnavailable
	}
	if configured != "" {
		if c, err := url.Parse(configured); err == nil && c.Hostname() != "" && net.ParseIP(c.Hostname()) == nil {
			if want := strings.ToLower(c.Hostname()); want != host {
				return RP{}, fmt.Errorf("%w: passkeys are bound to %s", ErrUnavailable, want)
			}
		}
	}
	if name == "" {
		name = "NeoDesk"
	}
	return RP{ID: host, Origin: page.Scheme + "://" + strings.ToLower(page.Host), Name: name}, nil
}

func (rp RP) webauthn(uv protocol.UserVerificationRequirement) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          rp.ID,
		RPDisplayName: rp.Name,
		RPOrigins:     []string{rp.Origin},
		// The console never runs in a frame of another site
		RPAllowCrossOrigin:    false,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: uv,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: CeremonyLifetime, TimeoutUVD: CeremonyLifetime},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: CeremonyLifetime, TimeoutUVD: CeremonyLifetime},
		},
	})
}

// Ceremony is what the console keeps in the session between the options
// and the answer.
type Ceremony struct {
	Purpose string `json:"purpose"`
	// UserID is the account; 0 for a sign-in without a user name.
	UserID  int64                `json:"user_id"`
	RPID    string               `json:"rp_id"`
	Origin  string               `json:"origin"`
	Session webauthn.SessionData `json:"session"`
}

// Account is the account a passkey is made for.
type Account struct {
	ID int64
	// Name is the user name, DisplayName what the person is called; the
	// authenticator shows them in its list of passkeys.
	Name, DisplayName string
}

// user is an account as the WebAuthn library asks for it.
type user struct {
	handle      []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.handle }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.displayName }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// loadUser returns the account with the credentials made for rpID.
func (s *Store) loadUser(ctx context.Context, userID int64, name, displayName, rpID string) (*user, []Passkey, error) {
	handle, err := s.handle(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	list, err := s.List(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	u := &user{handle: handle, name: name, displayName: displayName}
	if u.displayName == "" {
		u.displayName = name
	}
	var mine []Passkey
	for _, p := range list {
		if p.RPID == rpID {
			u.creds = append(u.creds, p.record)
			mine = append(mine, p)
		}
	}
	return u, mine, nil
}

// BeginRegistration returns the options for navigator.credentials.create
// and the ceremony to keep. The account's passkeys are excluded, so one
// authenticator is not added twice.
func (s *Store) BeginRegistration(ctx context.Context, rp RP, acct Account) (*protocol.CredentialCreation, Ceremony, error) {
	n, err := s.Count(ctx, acct.ID)
	if err != nil {
		return nil, Ceremony{}, err
	}
	if n >= MaxPerAccount {
		return nil, Ceremony{}, ErrTooMany
	}
	w, err := rp.webauthn(protocol.VerificationPreferred)
	if err != nil {
		return nil, Ceremony{}, err
	}
	u, _, err := s.loadUser(ctx, acct.ID, acct.Name, acct.DisplayName, rp.ID)
	if err != nil {
		return nil, Ceremony{}, err
	}
	options, session, err := w.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
	)
	if err != nil {
		return nil, Ceremony{}, err
	}
	return options, Ceremony{Purpose: PurposeRegister, UserID: acct.ID, RPID: rp.ID, Origin: rp.Origin, Session: *session}, nil
}

// FinishRegistration checks the browser's answer to BeginRegistration and
// stores the new passkey under name.
func (s *Store) FinishRegistration(ctx context.Context, rp RP, c Ceremony, acct Account, name string, answer []byte) (*Passkey, error) {
	name, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	if err := c.matches(rp, PurposeRegister, acct.ID, s.now()); err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	w, err := rp.webauthn(protocol.VerificationPreferred)
	if err != nil {
		return nil, err
	}
	u, _, err := s.loadUser(ctx, acct.ID, acct.Name, acct.DisplayName, rp.ID)
	if err != nil {
		return nil, err
	}
	cred, err := w.CreateCredential(u, c.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	discoverable := true
	if props := parsed.ClientExtensionResults.CredProps; props != nil && props.RK != nil {
		discoverable = *props.RK
	}
	passwordless := discoverable && parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified()
	return s.add(ctx, acct.ID, rp.ID, name, cred, passwordless)
}

// BeginSignIn returns the options for navigator.credentials.get and the
// ceremony to keep. userID 0 asks for any passkey of this site, whose
// authenticator names the account (PurposeSignIn, user verification
// required); otherwise only the account's passkeys are allowed (the
// second factor and the confirmation, user verification preferred).
func (s *Store) BeginSignIn(ctx context.Context, rp RP, purpose string, userID int64) (*protocol.CredentialAssertion, Ceremony, error) {
	if purpose == PurposeSignIn {
		w, err := rp.webauthn(protocol.VerificationRequired)
		if err != nil {
			return nil, Ceremony{}, err
		}
		options, session, err := w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			return nil, Ceremony{}, err
		}
		return options, Ceremony{Purpose: purpose, RPID: rp.ID, Origin: rp.Origin, Session: *session}, nil
	}
	if userID == 0 {
		return nil, Ceremony{}, fmt.Errorf("passkeys: a %s ceremony needs an account", purpose)
	}
	w, err := rp.webauthn(protocol.VerificationPreferred)
	if err != nil {
		return nil, Ceremony{}, err
	}
	u, _, err := s.loadUser(ctx, userID, "", "", rp.ID)
	if err != nil {
		return nil, Ceremony{}, err
	}
	if len(u.creds) == 0 {
		return nil, Ceremony{}, ErrNotFound
	}
	options, session, err := w.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, Ceremony{}, err
	}
	return options, Ceremony{Purpose: purpose, UserID: userID, RPID: rp.ID, Origin: rp.Origin, Session: *session}, nil
}

// Result is a passkey answer that passed.
type Result struct {
	UserID  int64
	Passkey Passkey
	// Verified says the authenticator verified the person (PIN,
	// biometrics), not only that someone touched it.
	Verified bool
}

// FinishSignIn checks the browser's answer to BeginSignIn: the origin,
// the relying party, the challenge, the signature with the stored public
// key, user verification where it was required, and a sign counter that
// went forward. A counter that went back says the passkey was copied: the
// answer is refused. On success the passkey's record and last use are
// stored.
func (s *Store) FinishSignIn(ctx context.Context, rp RP, c Ceremony, purpose string, userID int64, answer []byte) (Result, error) {
	if err := c.matches(rp, purpose, userID, s.now()); err != nil {
		return Result{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	stored, err := s.byCredentialID(ctx, parsed.RawID)
	if errors.Is(err, ErrNotFound) {
		return Result{}, fmt.Errorf("%w: unknown credential", ErrCeremony)
	}
	if err != nil {
		return Result{}, err
	}
	if stored.RPID != rp.ID {
		return Result{}, fmt.Errorf("%w: the passkey was made for %s", ErrCeremony, stored.RPID)
	}
	var cred *webauthn.Credential
	if purpose == PurposeSignIn {
		w, err := rp.webauthn(protocol.VerificationRequired)
		if err != nil {
			return Result{}, err
		}
		handler := func(rawID, handle []byte) (webauthn.User, error) {
			owner, err := s.userOfHandle(ctx, handle)
			if err != nil {
				return nil, err
			}
			if owner == 0 || owner != stored.UserID {
				return nil, fmt.Errorf("the user handle is not the passkey's account")
			}
			u, _, err := s.loadUser(ctx, owner, "", "", rp.ID)
			return u, err
		}
		_, cred, err = w.ValidatePasskeyLogin(handler, c.Session, parsed)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrCeremony, err)
		}
	} else {
		if stored.UserID != userID {
			return Result{}, fmt.Errorf("%w: the passkey is another account's", ErrCeremony)
		}
		w, err := rp.webauthn(protocol.VerificationPreferred)
		if err != nil {
			return Result{}, err
		}
		u, _, err := s.loadUser(ctx, userID, "", "", rp.ID)
		if err != nil {
			return Result{}, err
		}
		cred, err = w.ValidateLogin(u, c.Session, parsed)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrCeremony, err)
		}
	}
	if cred.Authenticator.CloneWarning {
		return Result{}, fmt.Errorf("%w: the sign counter went back, the passkey may be copied", ErrCeremony)
	}
	if err := s.used(ctx, stored, cred); err != nil {
		return Result{}, err
	}
	stored.record = *cred
	return Result{UserID: stored.UserID, Passkey: *stored, Verified: parsed.Response.AuthenticatorData.Flags.HasUserVerified()}, nil
}

// matches checks that a kept ceremony is the one this answer belongs to.
func (c Ceremony) matches(rp RP, purpose string, userID int64, now time.Time) error {
	switch {
	case c.Purpose == "" || c.Session.Challenge == "":
		return fmt.Errorf("%w: no ceremony was started", ErrCeremony)
	case c.Purpose != purpose:
		return fmt.Errorf("%w: the ceremony was started for %s", ErrCeremony, c.Purpose)
	case c.UserID != userID:
		return fmt.Errorf("%w: the ceremony was started for another account", ErrCeremony)
	case c.RPID != rp.ID || c.Origin != rp.Origin:
		return fmt.Errorf("%w: the ceremony was started at another address", ErrCeremony)
	case !c.Session.Expires.IsZero() && now.After(c.Session.Expires):
		return fmt.Errorf("%w: the ceremony expired", ErrCeremony)
	}
	return nil
}
