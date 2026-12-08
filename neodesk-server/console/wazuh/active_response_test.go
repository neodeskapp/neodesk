package wazuh

import "testing"

// A command's field: an address a firewall rule may name and that isn't
// the manager's, an account other than root.
func TestActiveResponseFieldsAreChecked(t *testing.T) {
	c := &Connection{APIURL: "https://10.213.0.10:55000"}
	addr, user := ARField{Name: "srcip", Kind: "address"}, ARField{Name: "dstuser", Kind: "user"}
	for _, bad := range []string{"", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "10.213.0.10", "example.com", "192.0.2.1; rm"} {
		if _, err := checkARField(t.Context(), c, addr, bad); err == nil {
			t.Errorf("address %q was taken", bad)
		}
	}
	if got, err := checkARField(t.Context(), c, addr, "198.51.100.7"); err != nil || got != "198.51.100.7" {
		t.Errorf("a plain address: %q %v", got, err)
	}
	for _, bad := range []string{"", "root", "a/b", "-rf", "x;y"} {
		if _, err := checkARField(t.Context(), c, user, bad); err == nil {
			t.Errorf("account %q was taken", bad)
		}
	}
	if _, err := checkARField(t.Context(), c, user, "jdoe"); err != nil {
		t.Errorf("jdoe: %v", err)
	}
}
