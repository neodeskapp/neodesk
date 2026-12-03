package toolkit

import (
	"context"
	"net"
	"syscall"
	"testing"
)

// TestPrivateTargetsNeedServerSettings: the certificate check and the DNS
// records reach private networks only for an account that may change the
// server's settings. An account with Connect to devices alone (operator,
// global_admin) is refused a private address or a name that has one before
// anything is asked or connected, and still reaches public hosts (#596).
func TestPrivateTargetsNeedServerSettings(t *testing.T) {
	var dialed, asked []string
	s := newSite(t, Options{Network: Network{
		Lookup: func(_ context.Context, host string) ([]string, error) {
			if host == "nas.lan" {
				return []string{"192.168.1.20"}, nil
			}
			return []string{"93.184.216.34"}, nil
		},
		Dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, syscall.ECONNREFUSED
		},
		Records: fakeRecords{asked: &asked},
	}})
	for _, role := range []string{"operator", "global_admin"} {
		cookie := s.signIn(role)
		for path, bodies := range map[string]map[string]string{
			"/api/toolkit/ssl": {
				`{"host":"10.0.0.5"}`:         "Blocked IP address: 10.0.0.5",
				`{"host":"[fd00::5]:8443"}`:   "Blocked IP address: fd00::5",
				`{"host":"100.64.0.1"}`:       "Blocked IP address: 100.64.0.1",
				`{"host":"nas.lan"}`:          "Hostname nas.lan resolves to blocked address 192.168.1.20",
				`{"host":"https://nas.lan/"}`: "Hostname nas.lan resolves to blocked address 192.168.1.20",
			},
			"/api/toolkit/whois": {`{"domain":"nas.lan"}`: "Hostname nas.lan resolves to blocked address 192.168.1.20"},
		} {
			for body, want := range bodies {
				dialed, asked = nil, nil
				status, answer := s.post(cookie, path, body)
				if status != 400 || answer != `{"success":false,"error":"`+want+`"}` {
					t.Errorf("%s %s %s: %d %s, want 400 %s", role, path, body, status, answer, want)
				}
				if len(dialed) != 0 || len(asked) != 0 {
					t.Errorf("%s %s %s: connected to %q, asked %q", role, path, body, dialed, asked)
				}
			}
		}
		dialed = nil
		if status, answer := s.post(cookie, "/api/toolkit/ssl", `{"host":"example.com"}`); status != 200 || len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
			t.Errorf("%s, a public host: %d %s, connections %q", role, status, answer, dialed)
		}
	}
	for _, role := range []string{"admin", "super_admin"} {
		cookie := s.signIn(role)
		dialed = nil
		if status, answer := s.post(cookie, "/api/toolkit/ssl", `{"host":"10.0.0.5"}`); status != 200 || len(dialed) != 1 || dialed[0] != "10.0.0.5:443" {
			t.Errorf("%s, a private address: %d %s, connections %q", role, status, answer, dialed)
		}
		dialed = nil
		if status, answer := s.post(cookie, "/api/toolkit/ssl", `{"host":"nas.lan"}`); status != 200 || len(dialed) != 1 || dialed[0] != "192.168.1.20:443" {
			t.Errorf("%s, a private name: %d %s, connections %q", role, status, answer, dialed)
		}
		asked = nil
		if status, answer := s.post(cookie, "/api/toolkit/whois", `{"domain":"nas.lan"}`); status != 200 || len(asked) == 0 {
			t.Errorf("%s, the records of a private name: %d %s, asked %q", role, status, answer, asked)
		}
		// Loopback stays refused for everyone
		if status, answer := s.post(cookie, "/api/toolkit/ssl", `{"host":"127.0.0.1"}`); status != 400 {
			t.Errorf("%s, loopback: %d %s", role, status, answer)
		}
	}
}
