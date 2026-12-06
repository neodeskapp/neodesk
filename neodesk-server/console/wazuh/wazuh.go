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
	// Note says more about a permission broader than its use.
	Note string `json:"note,omitempty"`
	// Denied are the narrower resources the user is denied the action
	// on, in a test's missing permissions.
	Denied []string `json:"denied,omitempty"`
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
	// Notes say how the setup makes and owns these objects.
	Notes []string `json:"notes"`
}
