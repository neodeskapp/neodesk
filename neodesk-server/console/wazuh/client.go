package wazuh

import (
	"context"
	"strings"
)

// Client is what NeoDesk asks of one Wazuh server. v4 implements it for
// Wazuh 4.x; nothing outside that file names a 4.x endpoint or index.
// Later parts add alerts by cursor, states, groups, enrolment, active
// response and content files to it.
type Client interface {
	// Login signs the API user in, or keeps the token it has while that
	// is valid. Every API call signs in by itself; Login is for the test.
	Login(ctx context.Context) error
	// Info reads the version and whether Wazuh is a cluster.
	Info(ctx context.Context) (Info, error)
	// Capabilities says what NeoDesk can do with a server of version v,
	// and why not where it can't.
	Capabilities(v Version) []Capability
	// Roles is what NeoDesk's API and indexer users need on version v.
	Roles(v Version) Roles
	// OwnPermissions reads what the connection's API user may do.
	OwnPermissions(ctx context.Context) (Grants, error)
	// Agents reads a page of the agents.
	Agents(ctx context.Context, q AgentQuery) (*AgentPage, error)

	// IndexerLogin signs the indexer user in and answers its name.
	IndexerLogin(ctx context.Context) (string, error)
	// IndexerHealth reads the indexer cluster's health.
	IndexerHealth(ctx context.Context) (IndexerHealth, error)
	// ReadIndex checks that the indexer user may read an index pattern.
	ReadIndex(ctx context.Context, p IndexPattern) (IndexAccess, error)

	// SetUp creates the API role and user and the indexer role and user
	// of Roles(v) with an admin login, which it does not keep.
	SetUp(ctx context.Context, v Version, admin AdminLogin, users Users) ([]SetupStep, error)
}

// Info is what the API says about the server.
type Info struct {
	Version  Version `json:"-"`
	Hostname string  `json:"hostname"`
	Cluster  Cluster `json:"cluster"`
}

// Cluster is whether Wazuh runs as a cluster, and its name and the
// answering node when it does.
type Cluster struct {
	Enabled bool   `json:"enabled"`
	Running bool   `json:"running"`
	Name    string `json:"name"`
	Node    string `json:"node"`
}

// Grants is what Wazuh says an API user may do: per action, the
// resources and whether each is allowed. In the white mode (Wazuh's
// default) what is not allowed is denied; in the black mode what is not
// denied is allowed.
type Grants struct {
	Black   bool
	Actions map[string]map[string]string
}

// Allows reports whether the grants hold the permission: the action on
// that resource, or on every resource.
func (g Grants) Allows(p Permission) bool {
	rules := g.Actions[p.Action]
	effect := rules[p.Resource]
	if effect == "" {
		effect = rules["*:*:*"]
	}
	if effect == "" && strings.HasSuffix(p.Resource, ":*") {
		// "agent:id:*" also counts for one written as "agent:*:*"
		parts := strings.SplitN(p.Resource, ":", 2)
		effect = rules[parts[0]+":*:*"]
	}
	switch effect {
	case "allow":
		return true
	case "deny":
		return false
	}
	return g.Black
}

// AgentQuery is which agents a page holds.
type AgentQuery struct {
	Offset, Limit int
	// Status keeps the agents in these states: active, pending,
	// never_connected, disconnected.
	Status []string
}

// MaxAgentPage is the largest page of agents Wazuh answers.
const MaxAgentPage = 500

// Agent is a Wazuh agent.
type Agent struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	IP            string   `json:"ip"`
	RegisterIP    string   `json:"register_ip"`
	Status        string   `json:"status"`
	Version       string   `json:"version"`
	LastKeepAlive string   `json:"last_keepalive"`
	DateAdd       string   `json:"date_add"`
	OS            AgentOS  `json:"os"`
	Groups        []string `json:"groups"`
	Node          string   `json:"node"`
	GroupConfig   string   `json:"group_config_status"`
}

// AgentOS is an agent's operating system.
type AgentOS struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Version  string `json:"version"`
	Arch     string `json:"arch"`
}

// AgentPage is a page of agents, how many there are, and what Wazuh could
// not read when it answered only part.
type AgentPage struct {
	Agents  []Agent   `json:"agents"`
	Total   int       `json:"total"`
	Failed  []Failure `json:"failed"`
	Partial bool      `json:"partial"`
}

// Failure is what Wazuh could not do for some items of a request it did
// in part (its "error": 2) or not at all ("error": 1).
type Failure struct {
	Code    int      `json:"code"`
	Message string   `json:"message"`
	IDs     []string `json:"ids"`
}

// IndexerHealth is the indexer cluster's health.
type IndexerHealth struct {
	Cluster string `json:"cluster"`
	// Status is green, yellow or red.
	Status string `json:"status"`
	Nodes  int    `json:"nodes"`
}

// IndexAccess is what reading an index pattern showed.
type IndexAccess struct {
	Readable bool `json:"readable"`
	// Indices is false while no index matches the pattern yet.
	Indices   bool  `json:"indices"`
	Documents int64 `json:"documents"`
}

// AdminLogin is the Wazuh admin login the setup uses once. Either half
// may be empty: the setup then leaves that side alone.
type AdminLogin struct {
	APIUser         string `json:"api_user"`
	APIPassword     string `json:"api_password"`
	IndexerUser     string `json:"indexer_user"`
	IndexerPassword string `json:"indexer_password"`
}

// Users are NeoDesk's two users the setup creates or updates, with the
// passwords it gives them.
type Users struct {
	APIUser, APIPassword         string
	IndexerUser, IndexerPassword string
}

// SetupStep is one thing the setup did, or failed to do.
type SetupStep struct {
	Target string `json:"target"`
	// What names the object: "policy neodesk_agents", "user neodesk".
	What string `json:"what"`
	// Done is created, updated, linked or kept.
	Done  string `json:"done"`
	Error string `json:"error,omitempty"`
}
