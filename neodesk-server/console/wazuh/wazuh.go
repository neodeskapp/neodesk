// Package wazuh connects NeoDesk to Wazuh servers: it reads agents,
// alerts and states from them and changes what NeoDesk manages there.
// NeoDesk is the active side in both directions: Wazuh gets an API user
// with a narrow role and a read-only indexer user, and never calls
// NeoDesk.
//
// # Connections
//
// A connection (store.go, table wazuh_connections) is one Wazuh server:
// its API address, user and password, its indexer's address, user and
// password, the CA certificates both are checked against, the dashboard's
// address for links, the lowest alert level that is read, the switches of
// what is kept in sync, and what the last test found (version, cluster).
// A connection belongs to the whole server or to one organization. The
// passwords are sealed with the integrations' Box, answered masked, and a
// mask sent back keeps the stored value.
//
// # Clients
//
// Client is what NeoDesk asks of a Wazuh server. v4.go is the Client for
// Wazuh 4.x and the only file that names a 4.x endpoint or index; a
// client for Wazuh 5 is a second implementation next to it. Every request
// goes through the integrations' Guard with the connection's CA
// certificates, and through the connection's token bucket (bucket.go):
// Wazuh blocks every API user for the rest of the minute once all of them
// together pass its limit, so a connection keeps to its own budget, 30
// requests a minute unless it says otherwise.
//
// # Test and setup
//
// The connection test (check.go) runs stage by stage: the API is
// reachable, its certificate is trusted, the user signs in, the version is
// supported, the user holds each permission of the role the client names;
// then the same for the indexer, and that each index pattern NeoDesk reads
// is readable. It names every missing permission and every unreadable
// index. The setup (setup.go) creates that role and its users from an
// admin login that is used once and never stored.
package wazuh

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a Wazuh version, like 4.14.11.
type Version struct {
	Major, Minor, Patch int
}

// ParseVersion reads "4.14.11", "v4.14.11" or "Wazuh v4.14.11".
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "Wazuh ")
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, false
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return Version{}, false
		}
		n[i] = v
	}
	return Version{n[0], n[1], n[2]}, true
}

func (v Version) String() string {
	if v.IsZero() {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// IsZero reports whether no version is known.
func (v Version) IsZero() bool { return v == Version{} }

// AtLeast reports whether v is o or later.
func (v Version) AtLeast(o Version) bool {
	if v.Major != o.Major {
		return v.Major > o.Major
	}
	if v.Minor != o.Minor {
		return v.Minor > o.Minor
	}
	return v.Patch >= o.Patch
}

// V is a version from its numbers.
func V(major, minor, patch int) Version { return Version{major, minor, patch} }

// Capability is something NeoDesk does with Wazuh that not every version
// can do. Reason says why it is not available, for the console to show.
type Capability struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Since     string `json:"since_version"`
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
}

// Permission is one action on one resource of Wazuh's API role, and what
// NeoDesk needs it for.
type Permission struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Purpose  string `json:"purpose"`
}

func (p Permission) String() string { return p.Action + " on " + p.Resource }

// Policy is a group of permissions on one kind of resource: one policy of
// Wazuh's API, which holds every action on every resource it lists.
type Policy struct {
	Name      string   `json:"name"`
	Actions   []string `json:"actions"`
	Resources []string `json:"resources"`
}

// APIRole is the role NeoDesk's API user needs, as the setup creates it.
type APIRole struct {
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions"`
	Policies    []Policy     `json:"policies"`
}

// IndexPattern is an index pattern NeoDesk reads, from which version, and
// a name inside it that no index has: the test asks for that name, which
// the indexer answers with 404 to a user who may read the pattern and with
// 403 to one who may not, also before an index of the pattern exists.
type IndexPattern struct {
	Pattern string `json:"pattern"`
	Purpose string `json:"purpose"`
	Since   string `json:"since_version"`
	Probe   string `json:"-"`
	since   Version
}

// IndexerRole is the role of NeoDesk's indexer user.
type IndexerRole struct {
	Name    string         `json:"name"`
	Cluster []string       `json:"cluster_permissions"`
	Indices []IndexPattern `json:"index_patterns"`
	// Actions are what the role allows on the index patterns.
	Actions []string `json:"allowed_actions"`
}

// Roles is what NeoDesk's two Wazuh users need: the docs, the test and
// the setup all read it from here.
type Roles struct {
	API     APIRole     `json:"api"`
	Indexer IndexerRole `json:"indexer"`
}
