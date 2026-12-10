package auth_test

import (
	"net/http"
	"testing"
)

func TestSignInRefusesTheNamesFromBefore400(t *testing.T) {
	w := newWorld(t, nil, setup{})
	w.addUser(user{name: "alice"})
	signedIn := w.agent()
	signedIn.signIn("alice")
	for _, c := range []struct {
		a          *agent
		path, body string
		want       string
	}{
		{w.agent(), "/api/auth/login", `{"username":"alice","password":"x","clientFingerprint":"fp"}`, "clientFingerprint is now named client_fingerprint; send client_fingerprint"},
		{w.agent(), "/api/auth/totp/verify", `{"recoveryCode":"0000-0000"}`, "recoveryCode is now named recovery_code; send recovery_code"},
		{w.agent(), "/api/auth/passkeys/signin", `{"credential":{},"clientFingerprint":"fp"}`, "clientFingerprint is now named client_fingerprint; send client_fingerprint"},
		{signedIn, "/api/auth/password", `{"currentPassword":"x","new_password":"y","confirm_password":"y"}`, "currentPassword is now named current_password; send current_password"},
		{signedIn, "/api/auth/password", `{"current_password":"x","newPassword":"y","confirmPassword":"y"}`, "confirmPassword is now named confirm_password; send confirm_password"},
	} {
		want(t, c.path+" "+c.body, c.a.post(c.path, c.body), http.StatusBadRequest, `{"success":false,"error":"`+c.want+`"}`)
	}
}
