package db

import (
	"bytes"
	"errors"
	"log"
	"reflect"
	"strings"
	"testing"
)

// A new or changed account name that another account has in another
// letter case is refused on both databases: "ADMIN" next to "admin" looks
// like the same person in the lists and the audit log. An account may
// still change the case of its own name (#398).
func TestUsernamesDifferingOnlyInCase(t *testing.T) {
	freshStores(t, func(t *testing.T, database Database) {
		admin := &User{Username: "case398admin", PasswordHash: "x", Role: "admin"}
		if err := database.CreateUser(admin); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"case398admin", "CASE398ADMIN", "Case398Admin"} {
			if err := database.CreateUser(&User{Username: name, PasswordHash: "x", Role: "viewer"}); !errors.Is(err, ErrUsernameTaken) {
				t.Errorf("CreateUser(%q): %v, want ErrUsernameTaken", name, err)
			}
		}
		other := &User{Username: "case398other", PasswordHash: "x", Role: "viewer"}
		if err := database.CreateUser(other); err != nil {
			t.Fatal(err)
		}
		if err := database.RenameUser(other.ID, "CASE398ADMIN"); !errors.Is(err, ErrUsernameTaken) {
			t.Errorf("rename to the admin's name in capitals: %v, want ErrUsernameTaken", err)
		}
		if u, _ := database.GetUserByID(other.ID); u == nil || u.Username != "case398other" {
			t.Errorf("the account after the refused rename: %+v", u)
		}
		if err := database.RenameUser(admin.ID, "Case398Admin"); err != nil {
			t.Errorf("the admin's own name in another case: %v", err)
		}
		if u, _ := database.GetUserByID(admin.ID); u == nil || u.Username != "Case398Admin" {
			t.Errorf("the admin after renaming itself: %+v", u)
		}
	})
}

// The start names the accounts an older server made with names that
// differ only in letter case, for an admin to rename (#398).
func TestStartNamesAccountsDifferingOnlyInCase(t *testing.T) {
	if got, want := caseOnlyNames([]string{"admin", "bob", "ADMIN", "Carol", "carol", "CAROL", "dave"}), [][]string{
		{"ADMIN", "admin"}, {"CAROL", "Carol", "carol"},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("caseOnlyNames: %q, want %q", got, want)
	}
	if got := caseOnlyNames([]string{"admin", "bob"}); len(got) != 0 {
		t.Errorf("caseOnlyNames without pairs: %q", got)
	}

	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(prev) })
	accounts := []accountName{{1, "admin", "local"}, {2, "ADMIN", "local"}, {3, "Erin", "ldap"}, {4, "erin2", "local"}}
	if err := lowerCaseDirectoryAccounts(accounts, func(int64, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if text := out.String(); !strings.Contains(text, `the accounts "ADMIN", "admin" differ only in letter case`) || strings.Count(text, "differ only in letter case") != 1 {
		t.Errorf("log:\n%s", text)
	}
}
