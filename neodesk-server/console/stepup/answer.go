package stepup

import (
	"net/http"
	"strconv"

	"github.com/neodeskapp/neodesk/neodesk-server/console/authn"
	"github.com/neodeskapp/neodesk/neodesk-server/console/kit"
)

// RefusalOf is the status and the language key of the text a check that
// did not pass is answered with: 400 for a missing or wrong password or
// code (the person is still signed in, so not 401), 429 for a locked
// account. The answer's code is res.Reason.
func RefusalOf(res Result) (status int, key string) {
	switch res.Reason {
	case PasswordRequired:
		return http.StatusBadRequest, "auth.password_required"
	case WrongPassword:
		return http.StatusBadRequest, "auth.current_password_wrong"
	case Locked:
		return http.StatusTooManyRequests, "auth.too_many_attempts"
	default:
		return http.StatusBadRequest, "auth.passkey_not_accepted"
	}
}

// Reconfirmed runs Reconfirm with the "password" and "code" of the
// request's body and answers when they don't fit (RefusalOf, with
// Retry-After for a locked account). It reports whether the change may go
// on; on a server error it answers nothing and returns the error.
func Reconfirmed(w http.ResponseWriter, r *http.Request, svc *authn.Service, a *authn.Account) (bool, error) {
	res, err := ReconfirmRequest(r, svc, a)
	if err != nil || res.OK {
		return res.OK, err
	}
	status, key := RefusalOf(res)
	if res.Reason == Locked {
		w.Header().Set("Retry-After", strconv.FormatInt(res.RetryAfter, 10))
	}
	kit.FailCode(w, r, status, kit.T(r, key, nil), res.Reason)
	return false, nil
}

// ReconfirmRequest is Reconfirm with the "password" and "code" of the
// request's body.
func ReconfirmRequest(r *http.Request, svc *authn.Service, a *authn.Account) (Result, error) {
	body := kit.Body(r)
	password, _ := body.Get("password").Str()
	code, _ := body.Get("code").Str()
	return Reconfirm(r.Context(), svc, a, kit.ClientIP(r), password, code)
}
