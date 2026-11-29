package cli

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store/storetest"
)

// password-sign-in on turns password sign-in back on in the database the
// server uses, writes the audit entry and leaves the note the console
// mails the super admins from; status says how it is; on when it is on
// already changes nothing.
func TestPasswordSignIn(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "db_v2.sqlite3")
	startServerSchema(t, file)
	open := func() *sql.DB {
		d, err := sql.Open("sqlite", "file:"+file)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	checkPasswordSignIn(t, "SQLite", map[string]string{"DB_PATH": file, "CONSOLE_DIR": root}, root, open, "?")

	dsn := os.Getenv(storetest.PostgresEnv)
	if dsn == "" {
		t.Logf("no %s: PostgreSQL is left out", storetest.PostgresEnv)
		return
	}
	pgDSN, _, drop := freshSchema(t, dsn, "nd_password_signin")
	defer drop()
	startServerSchema(t, pgDSN)
	openPG := func() *sql.DB {
		cfg, err := pgx.ParseConfig(pgDSN)
		if err != nil {
			t.Fatal(err)
		}
		return stdlib.OpenDB(*cfg)
	}
	checkPasswordSignIn(t, "PostgreSQL", map[string]string{"DB_TYPE": "postgres", "DATABASE_URL": pgDSN, "CONSOLE_DIR": root}, root, openPG, "$")
}

func checkPasswordSignIn(t *testing.T, name string, env map[string]string, cwd string, open func() *sql.DB, mark string) {
	t.Helper()
	q := func(query string) string {
		if mark == "$" {
			return strings.Replace(strings.Replace(query, "?", "$1", 1), "?", "$2", 1)
		}
		return query
	}
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		e := Env{Stdout: &out, Stderr: &out, Getenv: func(k string) string { return env[k] }}
		status := passwordSignIn(args, e, resetOptions{exists: func(p string) bool { _, err := os.Stat(p); return err == nil }, cwd: cwd})
		return status, out.String()
	}
	value := func(key string) string {
		d := open()
		defer d.Close()
		var v string
		_ = d.QueryRow(q(`SELECT value FROM server_config WHERE key = ?`), key).Scan(&v)
		return v
	}
	d := open()
	if _, err := d.Exec(q(`INSERT INTO server_config (key, value) VALUES (?, ?)`), "password_signin_off", "true"); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	if status, out := run("status"); status != 0 || !strings.Contains(out, "Password sign-in is off") {
		t.Errorf("%s: status while off: %d %q", name, status, out)
	}
	if status, out := run("on"); status != 0 || !strings.Contains(out, "Password sign-in is on again") {
		t.Fatalf("%s: on: %d %q", name, status, out)
	}
	if v := value("password_signin_off"); v != "false" {
		t.Errorf("%s: password_signin_off is %q", name, v)
	}
	if v := value(PasswordSignInNoticeKey); !strings.HasPrefix(v, "on:") {
		t.Errorf("%s: the note for the console is %q", name, v)
	}
	d = open()
	var details string
	if err := d.QueryRow(q(`SELECT details FROM audit_log WHERE action = ?`), "password_signin_on").Scan(&details); err != nil || !strings.Contains(details, "command line") {
		t.Errorf("%s: audit entry %q %v", name, details, err)
	}
	_ = d.Close()
	if status, out := run("status"); status != 0 || out != "Password sign-in is on.\n" {
		t.Errorf("%s: status while on: %d %q", name, status, out)
	}
	if status, out := run("on"); status != 0 || !strings.Contains(out, "on already") {
		t.Errorf("%s: on again: %d %q", name, status, out)
	}
	if status, out := run("off"); status != 1 || !strings.Contains(out, passwordSignInUsage) {
		t.Errorf("%s: off from the command line: %d %q", name, status, out)
	}
}
