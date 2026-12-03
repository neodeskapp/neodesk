package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// Revoking an API token leaves the accounts it created (#621): deleting
// them is the admin's call. The token list names them, so the revoke
// dialog can, and so do the revoke's answer and its audit entry. Accounts
// made in the browser, and accounts deleted since, are not named.
func TestRevokingATokenNamesTheAccountsItCreated(t *testing.T) {
	storetest.EachMigrated(t, func(t *testing.T, db *store.DB) { testRevokingATokenNamesTheAccountsItCreated(t, madeWorld(t, db)) })
}

func testRevokingATokenNamesTheAccountsItCreated(t *testing.T, w *world) {
	ctx := context.Background()
	value, id := w.makeToken("super_admin", `{"name":"script","permissions":`+allAdmin+`,"read_only":false,"expires_in_days":1}`)
	tok, browser := w.bearer(value), w.agent().signIn("super_admin")
	for _, name := range []string{"zoe", "anna", "gone"} {
		if res := tok.postJSON("/api/users", `{"username":"`+name+`","password":"Long-enough-pw-42!","role":"viewer"}`); res.status != http.StatusOK && res.status != http.StatusCreated {
			t.Fatalf("create %s with the token: %d %s", name, res.status, res.body)
		}
	}
	if res := browser.post("/api/users", `{"username":"bert","password":"Long-enough-pw-42!","role":"viewer"}`); res.status != http.StatusOK && res.status != http.StatusCreated {
		t.Fatalf("create bert in the browser: %d %s", res.status, res.body)
	}
	if _, err := w.db.Exec(ctx, `DELETE FROM users WHERE username = 'gone'`); err != nil {
		t.Fatal(err)
	}

	type named struct {
		Username string `json:"username"`
	}
	names := func(list []named) string {
		var out []string
		for _, a := range list {
			out = append(out, a.Username)
		}
		return strings.Join(out, ",")
	}
	var list struct {
		Data struct {
			Tokens []struct {
				ID       string  `json:"id"`
				Accounts []named `json:"accounts"`
			} `json:"tokens"`
		} `json:"data"`
	}
	res := browser.get("/api/panel/api-tokens")
	if err := json.Unmarshal([]byte(res.body), &list); err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, tk := range list.Data.Tokens {
		if tk.ID == id {
			got = names(tk.Accounts)
		}
	}
	if got != "anna,zoe" {
		t.Errorf("the accounts the token created: %q, want anna,zoe\n%s", got, res.body)
	}

	res = browser.do("DELETE", "/api/panel/api-tokens/"+id, "", "X-CSRF-Token", browser.csrf())
	var revoked struct {
		Data struct {
			Accounts []named `json:"accounts"`
		} `json:"data"`
	}
	if res.status != http.StatusOK || json.Unmarshal([]byte(res.body), &revoked) != nil || names(revoked.Data.Accounts) != "anna,zoe" {
		t.Errorf("revoke: %d %s, want the accounts anna and zoe", res.status, res.body)
	}
	var details string
	if err := w.db.QueryRow(ctx, `SELECT details FROM audit_log WHERE action = 'api_token_revoked' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil ||
		!strings.HasSuffix(details, ". Accounts created with it stay: anna, zoe") {
		t.Errorf("audit: %q %v", details, err)
	}
	for _, name := range []string{"anna", "zoe", "bert"} {
		var n int
		if err := w.db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE username = ?`, name).Scan(&n); err != nil || n != 1 {
			t.Errorf("account %s left with the token: %d %v", name, n, err)
		}
	}
}
