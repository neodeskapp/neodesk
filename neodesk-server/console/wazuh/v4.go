package wazuh

// The Client for Wazuh 4.x: the only file that names a 4.x endpoint or
// index. Checked against Wazuh 4.10.5 and 4.14.11 (the API's spec.yaml
// and real servers in CI).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MinVersion is the oldest Wazuh NeoDesk supports: from 4.8 on the
// vulnerabilities are in the indexer, and every 4.x before it is out of
// Wazuh's support.
var MinVersion = V(4, 8, 0)

// v4Capabilities are the 4.x features that not every 4.x has.
var v4Capabilities = []struct {
	id, name string
	since    Version
	reason   string
}{
	{"events_api", "Sending events through the API", V(4, 6, 0),
		"Wazuh takes events through its API from version 4.6 on."},
	{"vulnerabilities", "Vulnerabilities", V(4, 8, 0),
		"Wazuh keeps vulnerabilities in the indexer from version 4.8 on."},
	{"active_response", "Wazuh's active response", V(4, 0, 0), ""},
	{"sca", "Configuration checks (SCA)", V(4, 0, 0), ""},
	{"content", "Rules, decoders and lists from NeoDesk", V(4, 0, 0), ""},
	{"hot_reload", "Reloading rules without a restart", V(4, 13, 0),
		"Wazuh before 4.13 loads new rules only when the manager restarts."},
	{"inventory", "Inventory from the indexer", V(4, 13, 0),
		"Wazuh keeps the inventory in the indexer from version 4.13 on."},
	{"inventory_extended", "Users, services and browser extensions in the inventory", V(4, 14, 0),
		"Wazuh collects users, services and browser extensions from version 4.14 on."},
}

// v4Permissions is the API role of NeoDesk's user on Wazuh 4.x: every
// action the parts of NeoDesk's Wazuh support call, on the resource
// Wazuh checks it against (the x-rbac-actions of the API's spec.yaml).
// Each action is on every resource of its kind: the agents NeoDesk
// manages are not known in advance, and Wazuh's resources take a name or
// "*", no prefix.
var v4Permissions = []Permission{
	{"agent:read", "agent:id:*", "List the agents and link them to devices"},
	{"agent:create", "*:*:*", "Register the agents NeoDesk installs"},
	{"agent:delete", "agent:id:*", "Remove the agent of a device NeoDesk uninstalls it from"},
	{"agent:modify_group", "agent:id:*", "Put agents into the group of their organization"},
	{"agent:upgrade", "agent:id:*", "Upgrade agents and read the results"},
	{"group:read", "group:id:*", "Read the agent groups"},
	{"group:create", "*:*:*", "Create the group of an organization"},
	{"group:modify_assignments", "group:id:*", "Put agents into the group of their organization"},
	{"active-response:command", "agent:id:*", "Run Wazuh's active response from NeoDesk"},
	{"syscollector:read", "agent:id:*", "Read an agent's inventory"},
	{"sca:read", "agent:id:*", "Read an agent's configuration checks"},
	{"rules:read", "rule:file:*", "Read the installed content pack"},
	{"rules:update", "*:*:*", "Install the content pack's rules"},
	{"rules:delete", "rule:file:*", "Replace and roll back the content pack's rules"},
	{"decoders:read", "decoder:file:*", "Read the installed content pack"},
	{"decoders:update", "*:*:*", "Install the content pack's decoders"},
	{"decoders:delete", "decoder:file:*", "Replace and roll back the content pack's decoders"},
	{"lists:read", "list:file:*", "Read the lists NeoDesk keeps"},
	{"lists:update", "*:*:*", "Keep NeoDesk's lists up to date"},
	{"lists:delete", "list:file:*", "Replace NeoDesk's lists"},
	{"logtest:run", "*:*:*", "Check the content pack with Wazuh's logtest"},
	{"event:ingest", "*:*:*", "Send events through the API"},
	{"manager:read", "*:*:*", "Validate the configuration and read the manager's version"},
	{"manager:restart", "*:*:*", "Reload the rules (a restart before Wazuh 4.13)"},
	{"cluster:status", "*:*:*", "See whether Wazuh runs as a cluster"},
	{"cluster:read", "node:id:*", "Read the cluster's name and validate its configuration"},
	{"cluster:restart", "node:id:*", "Reload the rules on every node of a cluster"},
}

// v4PolicyNames name the policies of the role, one per resource.
var v4PolicyNames = map[string]string{
	"agent:id:*":     "neodesk_agents",
	"group:id:*":     "neodesk_groups",
	"rule:file:*":    "neodesk_rules",
	"decoder:file:*": "neodesk_decoders",
	"list:file:*":    "neodesk_lists",
	"node:id:*":      "neodesk_cluster",
	"*:*:*":          "neodesk_server",
}

// v4IndexPatterns are what NeoDesk's indexer user reads.
var v4IndexPatterns = []IndexPattern{
	{Pattern: "wazuh-alerts-*", Purpose: "Alerts", Probe: "wazuh-alerts-4.x-neodesk-access-check", since: V(4, 0, 0)},
	{Pattern: "wazuh-states-vulnerabilities-*", Purpose: "Vulnerabilities", Probe: "wazuh-states-vulnerabilities-neodesk-access-check", since: V(4, 8, 0)},
	{Pattern: "wazuh-states-inventory-*", Purpose: "Inventory", Probe: "wazuh-states-inventory-neodesk-access-check", since: V(4, 13, 0)},
}

// The names the setup gives the roles.
const (
	v4RoleName        = "neodesk"
	v4IndexerRoleName = "neodesk_read"
)

// v4IndexerCluster are the cluster permissions of the indexer role:
// reading with the multi-request APIs, and the health the test reads.
var v4IndexerCluster = []string{"cluster_composite_ops_ro", "cluster:monitor/health"}

// V4Roles is what NeoDesk's users need on Wazuh 4.x, for the docs.
func V4Roles() Roles { return (&v4{}).Roles(Version{}) }

type v4 struct {
	api     *endpoint
	indexer *endpoint
	creds   credentials
	tokens  *tokenCache
}

// credentials are the users a client signs in with.
type credentials struct {
	apiUser, apiPassword         string
	indexerUser, indexerPassword string
}

// tokenCache keeps the API token of one connection for its lifetime.
type tokenCache struct {
	mu      sync.Mutex
	key     string
	token   string
	expires time.Time
	now     func() time.Time
}

func newTokenCache(now func() time.Time) *tokenCache { return &tokenCache{now: now} }

func (t *tokenCache) get(key string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.key != key || t.token == "" || !t.now().Before(t.expires) {
		return ""
	}
	return t.token
}

func (t *tokenCache) set(key, token string, expires time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.key, t.token, t.expires = key, token, expires
}

func (t *tokenCache) drop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = ""
}

func (c *v4) Capabilities(v Version) []Capability {
	out := make([]Capability, 0, len(v4Capabilities))
	for _, k := range v4Capabilities {
		cp := Capability{ID: k.id, Name: k.name, Since: k.since.String(), Available: v.AtLeast(k.since)}
		if !cp.Available {
			cp.Reason = k.reason
		}
		out = append(out, cp)
	}
	return out
}

func (c *v4) Roles(v Version) Roles {
	role := APIRole{Name: v4RoleName, Permissions: append([]Permission(nil), v4Permissions...)}
	// One policy per resource, in the order the resources first appear
	at := map[string]int{}
	for _, p := range v4Permissions {
		i, ok := at[p.Resource]
		if !ok {
			i = len(role.Policies)
			at[p.Resource] = i
			role.Policies = append(role.Policies, Policy{Name: v4PolicyNames[p.Resource], Resources: []string{p.Resource}})
		}
		role.Policies[i].Actions = append(role.Policies[i].Actions, p.Action)
	}
	idx := IndexerRole{Name: v4IndexerRoleName, Cluster: append([]string(nil), v4IndexerCluster...), Actions: []string{"read"}}
	for _, p := range v4IndexPatterns {
		p.Since = p.since.String()
		idx.Indices = append(idx.Indices, p)
	}
	return Roles{API: role, Indexer: idx}
}

// IndexPatternAvailable reports whether version v has the pattern's
// indices, and the reason when it does not.
func IndexPatternAvailable(p IndexPattern, v Version) (bool, string) {
	if v.IsZero() || v.AtLeast(p.since) {
		return true, ""
	}
	return false, fmt.Sprintf("Wazuh has %s from version %d.%d on.", strings.ToLower(p.Purpose), p.since.Major, p.since.Minor)
}

// ---- the API

// envelope is every answer of Wazuh's API.
type envelope struct {
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
	Error   int             `json:"error"`
	// Title and Detail are set on an error status
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// itemsData is the data of an answer about many items.
type itemsData struct {
	Affected    json.RawMessage `json:"affected_items"`
	Total       int             `json:"total_affected_items"`
	TotalFailed int             `json:"total_failed_items"`
	Failed      []struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		ID []any `json:"id"`
	} `json:"failed_items"`
}

func (d *itemsData) failures() []Failure {
	out := make([]Failure, 0, len(d.Failed))
	for _, f := range d.Failed {
		ids := make([]string, 0, len(f.ID))
		for _, id := range f.ID {
			ids = append(ids, fmt.Sprint(id))
		}
		out = append(out, Failure{Code: f.Error.Code, Message: f.Error.Message, IDs: ids})
	}
	return out
}

func apiError(status int, body []byte) *RequestError {
	var e envelope
	_ = json.Unmarshal(body, &e)
	msg := strings.TrimSpace(e.Detail)
	if msg == "" {
		msg = strings.TrimSpace(e.Title)
	}
	if msg == "" {
		msg = strings.TrimSpace(e.Message)
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &RequestError{Target: TargetAPI, Status: status, Code: e.Error, Message: clip(msg, 300)}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func basic(user, password string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, password) }
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func (c *v4) tokenKey() string { return c.creds.apiUser + "\x00" + c.creds.apiPassword }

// tokenExpiry reads the exp claim of Wazuh's JWT, without checking it:
// only to know when to sign in again. 15 minutes when there is none.
func tokenExpiry(token string, now time.Time) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Exp int64 `json:"exp"`
			}
			if json.Unmarshal(raw, &claims) == nil && claims.Exp > 0 {
				return time.Unix(claims.Exp, 0)
			}
		}
	}
	return now.Add(15 * time.Minute)
}

func (c *v4) Login(ctx context.Context) error {
	_, err := c.token(ctx)
	return err
}

// token is the cached token, or a new one. A token is used until 30
// seconds before it ends.
func (c *v4) token(ctx context.Context) (string, error) {
	key := c.tokenKey()
	if t := c.tokens.get(key); t != "" {
		return t, nil
	}
	if c.creds.apiUser == "" || c.creds.apiPassword == "" {
		return "", &RequestError{Target: TargetAPI, Message: "the connection has no API user and password"}
	}
	res, err := c.api.send(ctx, http.MethodPost, "/security/user/authenticate", nil, nil, basic(c.creds.apiUser, c.creds.apiPassword))
	if err != nil {
		return "", err
	}
	if res.Status != http.StatusOK {
		c.api.count(resultOf(res.Status))
		return "", apiError(res.Status, res.Body)
	}
	var e envelope
	var data struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(res.Body, &e) != nil || json.Unmarshal(e.Data, &data) != nil || data.Token == "" {
		c.api.count(ResultFailed)
		return "", &RequestError{Target: TargetAPI, Status: res.Status, Message: "the sign-in answer holds no token"}
	}
	c.api.count(ResultOK)
	now := c.tokens.now()
	c.tokens.set(key, data.Token, tokenExpiry(data.Token, now).Add(-30*time.Second))
	return data.Token, nil
}

func resultOf(status int) string {
	switch {
	case status >= 200 && status < 300:
		return ResultOK
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ResultDenied
	}
	return ResultFailed
}

// call sends one API request with the token, signing in again once when
// Wazuh answers 401 (the token ended early, or was revoked). It answers
// the data of the envelope; Wazuh's "error" 1 (nothing done) is an error,
// "error" 2 (part done) is not and the caller reads the failed items.
func (c *v4) call(ctx context.Context, method, path string, q url.Values, body any) (*envelope, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.token(ctx)
		if err != nil {
			return nil, err
		}
		res, err := c.api.send(ctx, method, path, q, body, bearer(token))
		if err != nil {
			return nil, err
		}
		if res.Status == http.StatusUnauthorized && attempt == 0 {
			c.api.count(ResultDenied)
			c.tokens.drop()
			continue
		}
		if res.Status < 200 || res.Status >= 300 {
			c.api.count(resultOf(res.Status))
			return nil, apiError(res.Status, res.Body)
		}
		var e envelope
		if err := json.Unmarshal(res.Body, &e); err != nil {
			c.api.count(ResultFailed)
			return nil, &RequestError{Target: TargetAPI, Status: res.Status, Message: "the answer is not JSON"}
		}
		switch e.Error {
		case 0:
			c.api.count(ResultOK)
		case 2:
			c.api.count(ResultPartial)
		default:
			c.api.count(ResultFailed)
			msg := e.Message
			var d itemsData
			if json.Unmarshal(e.Data, &d) == nil && len(d.Failed) > 0 {
				msg = d.Failed[0].Error.Message
				return &e, &RequestError{Target: TargetAPI, Status: res.Status, Code: d.Failed[0].Error.Code, Message: clip(msg, 300)}
			}
			return &e, &RequestError{Target: TargetAPI, Status: res.Status, Code: e.Error, Message: clip(msg, 300)}
		}
		return &e, nil
	}
}

func (c *v4) Info(ctx context.Context) (Info, error) {
	var info Info
	e, err := c.call(ctx, http.MethodGet, "/", nil, nil)
	if err != nil {
		return info, err
	}
	var root struct {
		APIVersion string `json:"api_version"`
		Hostname   string `json:"hostname"`
	}
	if err := json.Unmarshal(e.Data, &root); err != nil {
		return info, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the answer names no version"}
	}
	v, ok := ParseVersion(root.APIVersion)
	if !ok {
		return info, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the version " + strconv.Quote(clip(root.APIVersion, 40)) + " can't be read"}
	}
	info.Version, info.Hostname = v, root.Hostname
	// The cluster: without cluster:status it stays unknown, which the
	// permission stage of the test names
	if e, err := c.call(ctx, http.MethodGet, "/cluster/status", nil, nil); err == nil {
		var st struct {
			Enabled string `json:"enabled"`
			Running string `json:"running"`
		}
		if json.Unmarshal(e.Data, &st) == nil {
			info.Cluster.Enabled, info.Cluster.Running = st.Enabled == "yes", st.Running == "yes"
		}
	} else if !Denied(err) {
		return info, err
	}
	if info.Cluster.Running {
		if e, err := c.call(ctx, http.MethodGet, "/cluster/local/info", nil, nil); err == nil {
			var d itemsData
			var nodes []struct {
				Node    string `json:"node"`
				Cluster string `json:"cluster"`
			}
			if json.Unmarshal(e.Data, &d) == nil && json.Unmarshal(d.Affected, &nodes) == nil && len(nodes) > 0 {
				info.Cluster.Name, info.Cluster.Node = nodes[0].Cluster, nodes[0].Node
			}
		} else if !Denied(err) {
			return info, err
		}
	}
	return info, nil
}

func (c *v4) OwnPermissions(ctx context.Context) (Grants, error) {
	g := Grants{Actions: map[string]map[string]string{}}
	e, err := c.call(ctx, http.MethodGet, "/security/users/me/policies", nil, nil)
	if err != nil {
		return g, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(e.Data, &raw); err != nil {
		return g, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the permissions can't be read"}
	}
	for action, v := range raw {
		if action == "rbac_mode" {
			var mode string
			_ = json.Unmarshal(v, &mode)
			g.Black = mode == "black"
			continue
		}
		var rules map[string]string
		if json.Unmarshal(v, &rules) == nil {
			g.Actions[action] = rules
		}
	}
	return g, nil
}

// agentFields are what NeoDesk reads of an agent.
const agentFields = "id,name,ip,registerIP,status,version,lastKeepAlive,dateAdd,os.name,os.platform,os.version,os.arch,group,node_name,group_config_status"

func (c *v4) Agents(ctx context.Context, q AgentQuery) (*AgentPage, error) {
	limit := q.Limit
	if limit <= 0 || limit > MaxAgentPage {
		limit = MaxAgentPage
	}
	params := url.Values{}
	params.Set("offset", strconv.Itoa(max(q.Offset, 0)))
	params.Set("limit", strconv.Itoa(limit))
	params.Set("select", agentFields)
	params.Set("sort", "+id")
	if len(q.Status) > 0 {
		params.Set("status", strings.Join(q.Status, ","))
	}
	e, err := c.call(ctx, http.MethodGet, "/agents", params, nil)
	if err != nil {
		return nil, err
	}
	var d itemsData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return nil, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the agents can't be read"}
	}
	var items []struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		IP            string `json:"ip"`
		RegisterIP    string `json:"registerIP"`
		Status        string `json:"status"`
		Version       string `json:"version"`
		LastKeepAlive string `json:"lastKeepAlive"`
		DateAdd       string `json:"dateAdd"`
		OS            struct {
			Name     string `json:"name"`
			Platform string `json:"platform"`
			Version  string `json:"version"`
			Arch     string `json:"arch"`
		} `json:"os"`
		Group             []string `json:"group"`
		NodeName          string   `json:"node_name"`
		GroupConfigStatus string   `json:"group_config_status"`
	}
	if len(d.Affected) > 0 {
		if err := json.Unmarshal(d.Affected, &items); err != nil {
			return nil, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the agents can't be read"}
		}
	}
	page := &AgentPage{Agents: make([]Agent, 0, len(items)), Total: d.Total, Failed: d.failures(), Partial: e.Error == 2}
	for _, it := range items {
		page.Agents = append(page.Agents, Agent{
			ID: it.ID, Name: it.Name, IP: it.IP, RegisterIP: it.RegisterIP, Status: it.Status, Version: it.Version,
			LastKeepAlive: it.LastKeepAlive, DateAdd: it.DateAdd,
			OS:     AgentOS{Name: it.OS.Name, Platform: it.OS.Platform, Version: it.OS.Version, Arch: it.OS.Arch},
			Groups: append([]string{}, it.Group...), Node: it.NodeName, GroupConfig: it.GroupConfigStatus,
		})
	}
	return page, nil
}

// ---- the indexer

// indexerError reads an OpenSearch error: {"error":{"reason":...}} or the
// security plugin's {"status":...,"message":...}.
func indexerError(status int, body []byte) *RequestError {
	var e struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	msg := strings.TrimSpace(e.Message)
	var inner struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}
	if len(e.Error) > 0 {
		if json.Unmarshal(e.Error, &inner) == nil && inner.Reason != "" {
			msg = inner.Reason
		} else {
			var s string
			if json.Unmarshal(e.Error, &s) == nil && s != "" {
				msg = s
			}
		}
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &RequestError{Target: TargetIndexer, Status: status, Message: clip(msg, 300)}
}

func (c *v4) indexerCall(ctx context.Context, method, path string, q url.Values, body any, auth func(*http.Request), out any) (int, error) {
	if c.indexer == nil {
		return 0, &RequestError{Target: TargetIndexer, Message: "the connection has no indexer address"}
	}
	res, err := c.indexer.send(ctx, method, path, q, body, auth)
	if err != nil {
		return 0, err
	}
	c.indexer.count(resultOf(res.Status))
	if res.Status < 200 || res.Status >= 300 {
		return res.Status, indexerError(res.Status, res.Body)
	}
	if out != nil {
		if err := json.Unmarshal(res.Body, out); err != nil {
			return res.Status, &RequestError{Target: TargetIndexer, Status: res.Status, Message: "the answer is not JSON"}
		}
	}
	return res.Status, nil
}

func (c *v4) indexerAuth() func(*http.Request) {
	return basic(c.creds.indexerUser, c.creds.indexerPassword)
}

func (c *v4) IndexerLogin(ctx context.Context) (string, error) {
	if c.creds.indexerUser == "" || c.creds.indexerPassword == "" {
		return "", &RequestError{Target: TargetIndexer, Message: "the connection has no indexer user and password"}
	}
	var info struct {
		UserName string `json:"user_name"`
	}
	if _, err := c.indexerCall(ctx, http.MethodGet, "/_plugins/_security/authinfo", nil, nil, c.indexerAuth(), &info); err != nil {
		return "", err
	}
	return info.UserName, nil
}

func (c *v4) IndexerHealth(ctx context.Context) (IndexerHealth, error) {
	var h struct {
		ClusterName string `json:"cluster_name"`
		Status      string `json:"status"`
		Nodes       int    `json:"number_of_nodes"`
	}
	if _, err := c.indexerCall(ctx, http.MethodGet, "/_cluster/health", nil, nil, c.indexerAuth(), &h); err != nil {
		return IndexerHealth{}, err
	}
	return IndexerHealth{Cluster: h.ClusterName, Status: h.Status, Nodes: h.Nodes}, nil
}

// ReadIndex searches the pattern and its probe, a name of the pattern no
// index has: the indexer refuses the search with 403 when the user may
// not read the pattern, also while no index of it exists, and answers it
// otherwise, the missing probe left out.
func (c *v4) ReadIndex(ctx context.Context, p IndexPattern) (IndexAccess, error) {
	q := url.Values{}
	q.Set("size", "0")
	q.Set("ignore_unavailable", "true")
	q.Set("track_total_hits", "true")
	var res struct {
		Shards struct {
			Total int `json:"total"`
		} `json:"_shards"`
		Hits struct {
			Total struct {
				Value int64 `json:"value"`
			} `json:"total"`
		} `json:"hits"`
	}
	// The patterns are this file's own: letters, dashes, dots and the star
	path := "/" + p.Pattern + "," + p.Probe + "/_search"
	status, err := c.indexerCall(ctx, http.MethodGet, path, q, nil, c.indexerAuth(), &res)
	if err != nil {
		if status == http.StatusForbidden {
			return IndexAccess{}, nil
		}
		return IndexAccess{}, err
	}
	return IndexAccess{Readable: true, Indices: res.Shards.Total > 0, Documents: res.Hits.Total.Value}, nil
}

// ---- the setup

// SetUp creates or updates, with the admin login: on the API one policy
// per resource of the role, the role with those policies and the user
// with the role; on the indexer the role, the internal user and the
// mapping between them. What exists is updated, so running it again
// repairs a role someone narrowed and gives the users new passwords.
func (c *v4) SetUp(ctx context.Context, v Version, admin AdminLogin, users Users) ([]SetupStep, error) {
	roles := c.Roles(v)
	var steps []SetupStep
	if admin.APIUser != "" {
		adm := &v4{api: c.api, creds: credentials{apiUser: admin.APIUser, apiPassword: admin.APIPassword}, tokens: newTokenCache(c.tokens.now)}
		s, err := adm.setUpAPI(ctx, roles.API, users)
		steps = append(steps, s...)
		if err != nil {
			return steps, err
		}
	}
	if admin.IndexerUser != "" {
		adm := &v4{indexer: c.indexer, creds: credentials{indexerUser: admin.IndexerUser, indexerPassword: admin.IndexerPassword}}
		s, err := adm.setUpIndexer(ctx, roles.Indexer, users)
		steps = append(steps, s...)
		if err != nil {
			return steps, err
		}
	}
	return steps, nil
}

// named is an item of the security lists: policies, roles, users.
type named struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Policies []int  `json:"policies"`
	Roles    []int  `json:"roles"`
}

func (c *v4) list(ctx context.Context, path string) ([]named, error) {
	q := url.Values{}
	q.Set("limit", "500")
	e, err := c.call(ctx, http.MethodGet, path, q, nil)
	if err != nil {
		return nil, err
	}
	var d itemsData
	var out []named
	if json.Unmarshal(e.Data, &d) != nil || json.Unmarshal(d.Affected, &out) != nil {
		return nil, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the list of " + strings.TrimPrefix(path, "/security/") + " can't be read"}
	}
	return out, nil
}

// createdID is the id of the item an answer created or changed.
func createdID(e *envelope) (int, error) {
	var d itemsData
	var items []named
	if json.Unmarshal(e.Data, &d) != nil || json.Unmarshal(d.Affected, &items) != nil || len(items) == 0 {
		return 0, &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the answer names no new item"}
	}
	return items[0].ID, nil
}

func ids(n []int) string {
	s := make([]string, len(n))
	for i, v := range n {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ",")
}

func (c *v4) setUpAPI(ctx context.Context, role APIRole, users Users) ([]SetupStep, error) {
	var steps []SetupStep
	fail := func(what string, err error) ([]SetupStep, error) {
		steps = append(steps, SetupStep{Target: TargetAPI, What: what, Error: err.Error()})
		return steps, err
	}
	if err := c.Login(ctx); err != nil {
		return fail("admin sign-in", err)
	}
	// Wazuh stores a policy with an action it does not know without a
	// word: check the role against the server's own list first
	if err := c.knowsRole(ctx, role); err != nil {
		return fail("role "+role.Name, err)
	}
	existing, err := c.list(ctx, "/security/policies")
	if err != nil {
		return fail("policies", err)
	}
	var policyIDs []int
	for _, p := range role.Policies {
		body := map[string]any{"actions": p.Actions, "resources": p.Resources, "effect": "allow"}
		what := "policy " + p.Name
		id := 0
		for _, ex := range existing {
			if ex.Name == p.Name {
				id = ex.ID
			}
		}
		if id != 0 {
			if _, err := c.call(ctx, http.MethodPut, "/security/policies/"+strconv.Itoa(id), nil, map[string]any{"policy": body}); err != nil {
				// Wazuh refuses an update that changes nothing
				var re *RequestError
				if !errors.As(err, &re) || !strings.Contains(strings.ToLower(re.Message), "already exist") {
					return fail(what, err)
				}
			}
			steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "updated"})
		} else {
			e, err := c.call(ctx, http.MethodPost, "/security/policies", nil, map[string]any{"name": p.Name, "policy": body})
			if err != nil {
				return fail(what, err)
			}
			if id, err = createdID(e); err != nil {
				return fail(what, err)
			}
			steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "created"})
		}
		policyIDs = append(policyIDs, id)
	}

	roles, err := c.list(ctx, "/security/roles")
	if err != nil {
		return fail("roles", err)
	}
	what := "role " + role.Name
	var roleItem *named
	for i := range roles {
		if roles[i].Name == role.Name {
			roleItem = &roles[i]
		}
	}
	if roleItem == nil {
		e, err := c.call(ctx, http.MethodPost, "/security/roles", nil, map[string]any{"name": role.Name})
		if err != nil {
			return fail(what, err)
		}
		id, err := createdID(e)
		if err != nil {
			return fail(what, err)
		}
		roleItem = &named{ID: id, Name: role.Name}
		steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "created"})
	} else {
		steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "kept"})
	}
	var link []int
	for _, id := range policyIDs {
		if !containsInt(roleItem.Policies, id) {
			link = append(link, id)
		}
	}
	if len(link) > 0 {
		q := url.Values{}
		q.Set("policy_ids", ids(link))
		if _, err := c.call(ctx, http.MethodPost, "/security/roles/"+strconv.Itoa(roleItem.ID)+"/policies", q, nil); err != nil {
			return fail("policies of role "+role.Name, err)
		}
		steps = append(steps, SetupStep{Target: TargetAPI, What: "policies of role " + role.Name, Done: "linked"})
	}

	all, err := c.list(ctx, "/security/users")
	if err != nil {
		return fail("users", err)
	}
	what = "user " + users.APIUser
	var user *named
	for i := range all {
		if all[i].Username == users.APIUser {
			user = &all[i]
		}
	}
	if user == nil {
		e, err := c.call(ctx, http.MethodPost, "/security/users", nil, map[string]any{"username": users.APIUser, "password": users.APIPassword})
		if err != nil {
			return fail(what, err)
		}
		id, err := createdID(e)
		if err != nil {
			return fail(what, err)
		}
		user = &named{ID: id, Username: users.APIUser}
		steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "created"})
	} else {
		if _, err := c.call(ctx, http.MethodPut, "/security/users/"+strconv.Itoa(user.ID), nil, map[string]any{"password": users.APIPassword}); err != nil {
			return fail(what, err)
		}
		steps = append(steps, SetupStep{Target: TargetAPI, What: what, Done: "updated"})
	}
	if !containsInt(user.Roles, roleItem.ID) {
		q := url.Values{}
		q.Set("role_ids", strconv.Itoa(roleItem.ID))
		if _, err := c.call(ctx, http.MethodPost, "/security/users/"+strconv.Itoa(user.ID)+"/roles", q, nil); err != nil {
			return fail("role of user "+users.APIUser, err)
		}
		steps = append(steps, SetupStep{Target: TargetAPI, What: "role of user " + users.APIUser, Done: "linked"})
	}
	return steps, nil
}

// knowsRole checks every permission of the role against the actions the
// server knows and the kinds of resource each takes.
func (c *v4) knowsRole(ctx context.Context, role APIRole) error {
	e, err := c.call(ctx, http.MethodGet, "/security/actions", nil, nil)
	if err != nil {
		return err
	}
	var actions map[string]struct {
		Resources []string `json:"resources"`
	}
	if err := json.Unmarshal(e.Data, &actions); err != nil || len(actions) == 0 {
		return &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "the list of actions can't be read"}
	}
	var unknown []string
	for _, p := range role.Permissions {
		a, ok := actions[p.Action]
		kind := p.Resource[:strings.LastIndexByte(p.Resource, ':')]
		if !ok || !containsString(a.Resources, kind) {
			unknown = append(unknown, p.String())
		}
	}
	if len(unknown) > 0 {
		return &RequestError{Target: TargetAPI, Status: http.StatusOK, Message: "this Wazuh does not know " + strings.Join(unknown, ", ")}
	}
	return nil
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (c *v4) setUpIndexer(ctx context.Context, role IndexerRole, users Users) ([]SetupStep, error) {
	var steps []SetupStep
	auth := c.indexerAuth()
	put := func(what, path string, body any) error {
		var res struct {
			Status string `json:"status"`
		}
		if _, err := c.indexerCall(ctx, http.MethodPut, "/_plugins/_security/api/"+path, nil, body, auth, &res); err != nil {
			steps = append(steps, SetupStep{Target: TargetIndexer, What: what, Error: err.Error()})
			return err
		}
		done := "updated"
		if strings.EqualFold(res.Status, "CREATED") {
			done = "created"
		}
		steps = append(steps, SetupStep{Target: TargetIndexer, What: what, Done: done})
		return nil
	}
	patterns := make([]string, 0, len(role.Indices))
	for _, p := range role.Indices {
		patterns = append(patterns, p.Pattern)
	}
	if err := put("role "+role.Name, "roles/"+url.PathEscape(role.Name), map[string]any{
		"description":         "NeoDesk reads alerts and states",
		"cluster_permissions": role.Cluster,
		"index_permissions":   []map[string]any{{"index_patterns": patterns, "allowed_actions": role.Actions}},
	}); err != nil {
		return steps, err
	}
	if err := put("user "+users.IndexerUser, "internalusers/"+url.PathEscape(users.IndexerUser), map[string]any{
		"password":      users.IndexerPassword,
		"backend_roles": []string{},
		"description":   "NeoDesk reads alerts and states",
	}); err != nil {
		return steps, err
	}
	if err := put("users of role "+role.Name, "rolesmapping/"+url.PathEscape(role.Name), map[string]any{
		"users": []string{users.IndexerUser},
	}); err != nil {
		return steps, err
	}
	return steps, nil
}
