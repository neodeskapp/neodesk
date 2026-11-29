package db

import "testing"

// The web console keeps an account's passkeys in its own tables; the
// rules the API's sign-in reads count them, a database without the
// tables counts none, and deleting the account here deletes them, so an
// id handed out again inherits nothing.
func TestAccountPasskeys(t *testing.T) {
	freshStores(t, func(t *testing.T, store Database) {
		u := &User{Username: "passkey-pia", PasswordHash: "hash", Role: "viewer"}
		if err := store.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		if rules, err := store.AccountSignInRules(u.ID); err != nil || rules.Passkeys != 0 {
			t.Fatalf("without the console's tables: %+v %v", rules, err)
		}
		if err := store.DeleteUser(-1); err != nil {
			t.Fatalf("delete without the console's tables: %v", err)
		}
		rawExec(t, store, `CREATE TABLE passkey_credentials (id INTEGER PRIMARY KEY, user_id BIGINT NOT NULL, credential_id TEXT NOT NULL)`)
		rawExec(t, store, `CREATE TABLE passkey_user_handles (user_id BIGINT PRIMARY KEY, handle TEXT NOT NULL)`)
		rawExec(t, store, `INSERT INTO passkey_credentials (id, user_id, credential_id) VALUES (1, ?, 'a'), (2, ?, 'b')`, u.ID, u.ID)
		rawExec(t, store, `INSERT INTO passkey_user_handles (user_id, handle) VALUES (?, 'h')`, u.ID)
		if rules, err := store.AccountSignInRules(u.ID); err != nil || rules.Passkeys != 2 {
			t.Fatalf("with two passkeys: %+v %v", rules, err)
		}
		if err := store.DeleteUser(u.ID); err != nil {
			t.Fatal(err)
		}
		if left := rawCount(t, store, `SELECT (SELECT COUNT(*) FROM passkey_credentials) + (SELECT COUNT(*) FROM passkey_user_handles)`); left != 0 {
			t.Fatalf("%d rows left after the deletion", left)
		}
	})
}

// rawCount reads one number on the store's own connection.
func rawCount(t *testing.T, store Database, query string) int64 {
	t.Helper()
	var n int64
	var err error
	switch d := store.(type) {
	case *SQLiteDB:
		err = d.db.QueryRow(query).Scan(&n)
	case *PostgresDB:
		err = d.pool.QueryRow(d.ctx, query).Scan(&n)
	default:
		t.Fatalf("no raw connection for %T", store)
	}
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}
