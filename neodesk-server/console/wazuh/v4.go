package wazuh

// The Client for Wazuh 4.x: the only file that names a 4.x endpoint,
// index, error number or version rule. Checked against Wazuh 4.10.5 and
// 4.14.11 (the API's spec.yaml and real servers in CI).

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// v4Min is the oldest Wazuh NeoDesk supports: from 4.8 on the
// vulnerabilities are in the indexer, and every 4.x before it is out of
// Wazuh's support.
var v4Min = V(4, 8, 0)

// v4Tested is the oldest version CI tests NeoDesk with
// (.github/test-wazuh/versions.txt) and the content pack's minimum. 4.8
// and 4.9 still work; the test warns that they are untested.
var v4Tested = V(4, 10, 0)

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

// restartNote is said next to the restart actions: they are broader than
// what NeoDesk does with them.
const restartNote = "Wazuh has no narrower action for reloading analysisd; NeoDesk restarts a manager only after a confirmation that names it."

// v4Permissions is the API role of NeoDesk's user on Wazuh 4.x: every
// action the parts of NeoDesk's Wazuh support call, on the resource
// Wazuh checks it against (the x-rbac-actions of the API's spec.yaml).
// Each action is on every resource of its kind: the agents NeoDesk
// manages are not known in advance, and Wazuh's resources take a name or
// "*", no prefix. The inventory comes from the indexer, so
// syscollector:read is not here.
var v4Permissions = []Permission{
	{Action: "agent:read", Resource: "agent:id:*", Purpose: "List the agents and link them to devices"},
	{Action: "agent:create", Resource: "*:*:*", Purpose: "Register the agents NeoDesk installs"},
	{Action: "agent:delete", Resource: "agent:id:*", Purpose: "Remove the agent of a device NeoDesk uninstalls it from"},
	{Action: "agent:modify_group", Resource: "agent:id:*", Purpose: "Put agents into the group of their organization"},
	{Action: "agent:upgrade", Resource: "agent:id:*", Purpose: "Upgrade agents and read the results"},
	{Action: "group:read", Resource: "group:id:*", Purpose: "Read the agent groups"},
	{Action: "group:create", Resource: "*:*:*", Purpose: "Create the group of an organization"},
	{Action: "group:modify_assignments", Resource: "group:id:*", Purpose: "Put agents into the group of their organization"},
	{Action: "active-response:command", Resource: "agent:id:*", Purpose: "Run Wazuh's active response from NeoDesk"},
	{Action: "sca:read", Resource: "agent:id:*", Purpose: "Read an agent's configuration checks"},
	{Action: "rules:read", Resource: "rule:file:*", Purpose: "Read the installed content pack"},
	{Action: "rules:update", Resource: "*:*:*", Purpose: "Install the content pack's rules"},
	{Action: "rules:delete", Resource: "rule:file:*", Purpose: "Replace and roll back the content pack's rules"},
	{Action: "decoders:read", Resource: "decoder:file:*", Purpose: "Read the installed content pack"},
	{Action: "decoders:update", Resource: "*:*:*", Purpose: "Install the content pack's decoders"},
	{Action: "decoders:delete", Resource: "decoder:file:*", Purpose: "Replace and roll back the content pack's decoders"},
	{Action: "lists:read", Resource: "list:file:*", Purpose: "Read the lists NeoDesk keeps"},
	{Action: "lists:update", Resource: "*:*:*", Purpose: "Keep NeoDesk's lists up to date"},
	{Action: "lists:delete", Resource: "list:file:*", Purpose: "Replace NeoDesk's lists"},
	{Action: "logtest:run", Resource: "*:*:*", Purpose: "Check the content pack with Wazuh's logtest"},
	{Action: "event:ingest", Resource: "*:*:*", Purpose: "Send events through the API"},
	{Action: "manager:read", Resource: "*:*:*", Purpose: "Validate the configuration and read the manager's version"},
	{Action: "manager:restart", Resource: "*:*:*", Purpose: "Reload the rules (a restart before Wazuh 4.13)", Note: restartNote},
	{Action: "cluster:status", Resource: "*:*:*", Purpose: "See whether Wazuh runs as a cluster"},
	{Action: "cluster:read", Resource: "node:id:*", Purpose: "Read the cluster's name and validate its configuration"},
	{Action: "cluster:restart", Resource: "node:id:*", Purpose: "Reload the rules on every node of a cluster", Note: restartNote},
}

// v4PolicyKeys name the policies of the role, one per resource: the
// setup calls them neodesk-<suffix>-<key>.
var v4PolicyKeys = map[string]string{
	"agent:id:*":     "agents",
	"group:id:*":     "groups",
	"rule:file:*":    "rules",
	"decoder:file:*": "decoders",
	"list:file:*":    "lists",
	"node:id:*":      "cluster",
	"*:*:*":          "server",
}

// v4IndexPatterns are what NeoDesk's indexer user reads.
var v4IndexPatterns = []IndexPattern{
	{Pattern: "wazuh-alerts-*", Purpose: "Alerts", Probe: "wazuh-alerts-4.x-neodesk-access-check", since: V(4, 0, 0)},
	{Pattern: "wazuh-states-vulnerabilities-*", Purpose: "Vulnerabilities", Probe: "wazuh-states-vulnerabilities-neodesk-access-check", since: V(4, 8, 0)},
	{Pattern: "wazuh-states-inventory-*", Purpose: "Inventory", Probe: "wazuh-states-inventory-neodesk-access-check", since: V(4, 13, 0)},
}

// v4IndexerCluster are the cluster permissions of the indexer role:
// reading with the multi-request APIs, and the health the test reads.
var v4IndexerCluster = []string{"cluster_composite_ops_ro", "cluster:monitor/health"}

// ObjectName is what the setup calls the objects of a connection whose
// suffix is suffix: the role and users, and with a key, a policy.
func ObjectName(suffix, key string) string {
	if key == "" {
		return "neodesk-" + suffix
	}
	return "neodesk-" + suffix + "-" + key
}

// V4Roles is what NeoDesk's users need on Wazuh 4.x, for the docs and the
// roles route. The names are the setup's pattern; people who make the
// users by hand may call them anything.
func V4Roles() Roles { return v4Roles("<suffix>") }

func v4Roles(suffix string) Roles {
	role := APIRole{Name: ObjectName(suffix, ""), Permissions: append([]Permission(nil), v4Permissions...)}
	// One policy per resource, in the order the resources first appear
	at := map[string]int{}
	for _, p := range v4Permissions {
		i, ok := at[p.Resource]
		if !ok {
			i = len(role.Policies)
			at[p.Resource] = i
			role.Policies = append(role.Policies, Policy{Name: ObjectName(suffix, v4PolicyKeys[p.Resource]), Resources: []string{p.Resource}})
		}
		role.Policies[i].Actions = append(role.Policies[i].Actions, p.Action)
	}
	idx := IndexerRole{Name: ObjectName(suffix, ""), Cluster: append([]string(nil), v4IndexerCluster...), Actions: []string{"read"}}
	for _, p := range v4IndexPatterns {
		p.Since = p.since.String()
		idx.Indices = append(idx.Indices, p)
	}
	return Roles{API: role, Indexer: idx}
}

type v4 struct {
	api     *endpoint
	indexer *endpoint
	creds   credentials
	tokens  *tokenCache
	// admin marks a client that signs in with an admin login: a 401 ends
	// its work instead of signing in again with the admin's password
	admin bool
}

// credentials are the users a client signs in with. rev changes with
// every change of a password (the sealed values differ), so a token is
// never used for credentials other than its own.
type credentials struct {
	apiUser, apiPassword         string
	indexerUser, indexerPassword string
	rev                          string
}

// credentialRev is a short digest of the sealed passwords.
func credentialRev(sealed ...string) string {
	h := sha256.New()
	for _, s := range sealed {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// tokenCache keeps API tokens by endpoint, user and credential revision.
// One sign-in per key runs at a time; the others wait for its token.
type tokenCache struct {
	mu      sync.Mutex
	entries map[string]*tokenEntry
	now     func() time.Time
}

type tokenEntry struct {
	// mu is held while a token is read or a sign-in runs
	mu      sync.Mutex
	token   string
	expires time.Time
}

func newTokenCache(now func() time.Time) *tokenCache {
	return &tokenCache{entries: map[string]*tokenEntry{}, now: now}
}

func (t *tokenCache) entry(key string) *tokenEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		e = &tokenEntry{}
		t.entries[key] = e
	}
	return e
}

// dropToken forgets a token Wazuh refused, and only that one: a newer
// token another request signed in for stays.
func (t *tokenCache) dropToken(key, token string) {
	e := t.entry(key)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token == token {
		e.token = ""
	}
}

func (c *v4) Supported(v Version) string {
	switch {
	case v.Major != v4Min.Major:
		return fmt.Sprintf("Wazuh %s is not supported yet: NeoDesk works with Wazuh %d.x from %s on.", v, v4Min.Major, v4Min)
	case !v.AtLeast(v4Min):
		return fmt.Sprintf("Wazuh %s is too old: NeoDesk works with Wazuh %s and later.", v, v4Min)
	}
	return ""
}

func (c *v4) Untested(v Version) string {
	if v.AtLeast(v4Tested) {
		return ""
	}
	return fmt.Sprintf("Wazuh %s is older than the oldest version NeoDesk is tested with (%d.%d): it should work, but nothing proves it.",
		v, v4Tested.Major, v4Tested.Minor)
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

func (c *v4) Roles(Version) Roles { return V4Roles() }

func (c *v4) PatternAvailable(p IndexPattern, v Version) (bool, string) {
	if v.IsZero() || v.AtLeast(p.since) {
		return true, ""
	}
	return false, fmt.Sprintf("Wazuh has %s from version %d.%d on.", strings.ToLower(p.Purpose), p.since.Major, p.since.Minor)
}

// ---- errors in NeoDesk's own words

// v4Codes are Wazuh 4.x error numbers and what NeoDesk says for them.
// Wazuh's own text is never shown: it can quote what it was sent.
var v4Codes = map[int]string{
	1701: "The agent does not exist.",
	1703: "This can't be done for the manager (agent 000).",
	1707: "The agent is not connected.",
	1710: "The group does not exist.",
	3013: "Wazuh runs no cluster.",
	4000: "Permission denied.",
	4002: "The role does not exist.",
	4005: "The name exists already.",
	4006: "Wazuh refused the policy.",
	4007: "The policy does not exist.",
	4009: "The name or the policy exists already.",
	4010: "The policy is not linked to the role.",
	4011: "The policy is linked to the role already.",
	4013: "The name exists already.",
	4016: "The role is not linked to the user.",
	4017: "The role is linked to the user already.",
	4019: "Wazuh does not know the resource.",
	5000: "Wazuh could not create the user.",
	5001: "The user does not exist.",
	5004: "Wazuh could not change or remove the user.",
	5007: "Wazuh refused the password as not safe enough.",
	5009: "Wazuh refused the password as not safe enough.",
	5011: "An administrator user can only be changed by itself.",
	6000: "Too many failed sign-ins from NeoDesk's address: Wazuh blocks it for a while.",
	6001: "Wazuh's limit of requests a minute was reached.",
	6005: "Wazuh's limit of events a minute was reached.",
}

// statusText is what NeoDesk says for an HTTP status without a known
// Wazuh error number.
func statusText(target string, status int) string {
	who := "Wazuh"
	if target == TargetIndexer {
		who = "The indexer"
	}
	switch {
	case status == http.StatusUnauthorized:
		return "Wrong user or password, or the sign-in has ended."
	case status == http.StatusForbidden:
		return "Permission denied."
	case status == http.StatusNotFound:
		return "Not found."
	case status == http.StatusRequestEntityTooLarge:
		return "The request is too large."
	case status == http.StatusTooManyRequests:
		return who + "'s limit of requests was reached."
	case status >= 500 && status != http.StatusInternalServerError:
		return who + " is not available."
	case status == http.StatusInternalServerError:
		return who + " failed with an internal error."
	}
	return who + " refused the request."
}

func codeText(target string, code, status int) string {
	if s, ok := v4Codes[code]; ok {
		return s
	}
	return statusText(target, status)
}

// envelope is every answer of Wazuh's API.
type envelope struct {
	Data  json.RawMessage `json:"data"`
	Error int             `json:"error"`
}

// itemsData is the data of an answer about many items.
type itemsData struct {
	Affected    json.RawMessage `json:"affected_items"`
	Total       int             `json:"total_affected_items"`
	TotalFailed int             `json:"total_failed_items"`
	Failed      []struct {
		Error struct {
			Code int `json:"code"`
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
		out = append(out, Failure{Code: f.Error.Code, Message: codeText(TargetAPI, f.Error.Code, http.StatusOK), IDs: ids})
	}
	return out
}

func apiError(status int, body []byte) *RequestError {
	code := codeOf(body)
	kind := KindFailed
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		kind = KindDenied
	}
	return &RequestError{Target: TargetAPI, Kind: kind, Status: status, Code: code, Message: codeText(TargetAPI, code, status)}
}

func basic(user, password string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(user, password) }
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

// ---- the API

func (c *v4) tokenKey() string {
	return c.api.base.String() + "\x00" + c.creds.apiUser + "\x00" + c.creds.rev
}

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
// seconds before it ends. One sign-in per key runs at a time.
func (c *v4) token(ctx context.Context) (string, error) {
	e := c.tokens.entry(c.tokenKey())
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token != "" && c.tokens.now().Before(e.expires) {
		return e.token, nil
	}
	if c.creds.apiUser == "" || c.creds.apiPassword == "" {
		return "", &RequestError{Target: TargetAPI, Kind: KindInvalid, Message: "the connection has no API user and password"}
	}
	res, err := c.api.send(ctx, http.MethodPost, "/security/user/authenticate", nil, nil, basic(c.creds.apiUser, c.creds.apiPassword))
	if err != nil {
		return "", err
	}
	if res.Status != http.StatusOK {
		c.api.count(resultOf(res.Status))
		return "", apiError(res.Status, res.Body)
	}
	var env envelope
	var data struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(res.Body, &env) != nil || json.Unmarshal(env.Data, &data) != nil || data.Token == "" {
		c.api.count(ResultFailed)
		return "", &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: res.Status, Message: "the sign-in answer holds no token"}
	}
	c.api.count(ResultOK)
	e.token = data.Token
	e.expires = tokenExpiry(data.Token, c.tokens.now()).Add(-30 * time.Second)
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

// call sends one API request with the token. A 401 (a token Wazuh ended
// early, or revoked after a change of the user's roles) signs in again
// once, unless the client works with an admin login. Wazuh's "error" 1
// (nothing done) is an error; "error" 2 (part done) is a KindPartial
// error unless partialOK, when the caller reads the failed items itself.
func (c *v4) call(ctx context.Context, method, path string, q url.Values, body any, partialOK bool) (*envelope, error) {
	for attempt := 0; ; attempt++ {
		token, err := c.token(ctx)
		if err != nil {
			return nil, err
		}
		res, err := c.api.send(ctx, method, path, q, body, bearer(token))
		if err != nil {
			return nil, err
		}
		if res.Status == http.StatusUnauthorized && attempt == 0 && !c.admin {
			c.api.count(ResultDenied)
			c.tokens.dropToken(c.tokenKey(), token)
			continue
		}
		if res.Status < 200 || res.Status >= 300 {
			c.api.count(resultOf(res.Status))
			return nil, apiError(res.Status, res.Body)
		}
		var env envelope
		if err := json.Unmarshal(res.Body, &env); err != nil {
			c.api.count(ResultFailed)
			return nil, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: res.Status, Message: "the answer is not JSON"}
		}
		if env.Error == 0 {
			c.api.count(ResultOK)
			return &env, nil
		}
		var d itemsData
		_ = json.Unmarshal(env.Data, &d)
		failed := d.failures()
		code := 0
		if len(failed) > 0 {
			code = failed[0].Code
		}
		if env.Error == 2 {
			c.api.count(ResultPartial)
			if partialOK {
				return &env, nil
			}
			return &env, &RequestError{Target: TargetAPI, Kind: KindPartial, Status: res.Status, Code: code, Failed: failed,
				Message: fmt.Sprintf("Wazuh did only part of it: %d of %d failed (%s)", d.TotalFailed, d.Total+d.TotalFailed, codeText(TargetAPI, code, res.Status))}
		}
		c.api.count(ResultFailed)
		return &env, &RequestError{Target: TargetAPI, Kind: KindFailed, Status: res.Status, Code: code, Failed: failed,
			Message: codeText(TargetAPI, code, res.Status)}
	}
}

func (c *v4) Info(ctx context.Context) (Info, error) {
	var info Info
	env, err := c.call(ctx, http.MethodGet, "/", nil, nil, false)
	if err != nil {
		return info, err
	}
	var root struct {
		APIVersion string `json:"api_version"`
		Hostname   string `json:"hostname"`
	}
	if err := json.Unmarshal(env.Data, &root); err != nil {
		return info, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the answer names no version"}
	}
	v, ok := ParseVersion(root.APIVersion)
	if !ok {
		return info, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the version in the answer can't be read"}
	}
	info.Version, info.Hostname = v, clip(root.Hostname, 253)
	// The cluster: without cluster:status it stays unknown, which the
	// permission stage of the test names
	if env, err := c.call(ctx, http.MethodGet, "/cluster/status", nil, nil, false); err == nil {
		var st struct {
			Enabled string `json:"enabled"`
			Running string `json:"running"`
		}
		if json.Unmarshal(env.Data, &st) == nil {
			info.Cluster.Enabled, info.Cluster.Running = st.Enabled == "yes", st.Running == "yes"
		}
	} else if !Denied(err) {
		return info, err
	}
	if info.Cluster.Running {
		if env, err := c.call(ctx, http.MethodGet, "/cluster/local/info", nil, nil, false); err == nil {
			var d itemsData
			var nodes []struct {
				Node    string `json:"node"`
				Cluster string `json:"cluster"`
			}
			if json.Unmarshal(env.Data, &d) == nil && json.Unmarshal(d.Affected, &nodes) == nil && len(nodes) > 0 {
				info.Cluster.Name, info.Cluster.Node = clip(nodes[0].Cluster, 100), clip(nodes[0].Node, 100)
			}
		} else if !Denied(err) {
			return info, err
		}
	}
	return info, nil
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func (c *v4) OwnPermissions(ctx context.Context) (Grants, error) {
	g := Grants{Actions: map[string]map[string]string{}}
	env, err := c.call(ctx, http.MethodGet, "/security/users/me/policies", nil, nil, false)
	if err != nil {
		return g, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &raw); err != nil {
		return g, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the permissions can't be read"}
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
	env, err := c.call(ctx, http.MethodGet, "/agents", params, nil, true)
	if err != nil {
		return nil, err
	}
	var d itemsData
	if err := json.Unmarshal(env.Data, &d); err != nil {
		return nil, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the agents can't be read"}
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
			return nil, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the agents can't be read"}
		}
	}
	page := &AgentPage{Agents: make([]Agent, 0, len(items)), Total: d.Total, Failed: d.failures(), Partial: env.Error == 2}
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

func indexerError(status int) *RequestError {
	kind := KindFailed
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		kind = KindDenied
	}
	return &RequestError{Target: TargetIndexer, Kind: kind, Status: status, Message: statusText(TargetIndexer, status)}
}

func (c *v4) indexerCall(ctx context.Context, method, path string, q url.Values, body any, auth func(*http.Request), out any) (int, error) {
	if c.indexer == nil {
		return 0, &RequestError{Target: TargetIndexer, Kind: KindInvalid, Message: "the connection has no indexer address"}
	}
	res, err := c.indexer.send(ctx, method, path, q, body, auth)
	if err != nil {
		return 0, err
	}
	c.indexer.count(resultOf(res.Status))
	if res.Status < 200 || res.Status >= 300 {
		return res.Status, indexerError(res.Status)
	}
	if out != nil {
		if err := json.Unmarshal(res.Body, out); err != nil {
			return res.Status, &RequestError{Target: TargetIndexer, Kind: KindInvalid, Status: res.Status, Message: "the answer is not JSON"}
		}
	}
	return res.Status, nil
}

func (c *v4) indexerAuth() func(*http.Request) {
	return basic(c.creds.indexerUser, c.creds.indexerPassword)
}

func (c *v4) IndexerLogin(ctx context.Context) (string, error) {
	if c.creds.indexerUser == "" || c.creds.indexerPassword == "" {
		return "", &RequestError{Target: TargetIndexer, Kind: KindInvalid, Message: "the connection has no indexer user and password"}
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
	return IndexerHealth{Cluster: clip(h.ClusterName, 100), Status: clip(h.Status, 10), Nodes: h.Nodes}, nil
}

// ReadIndex searches the pattern and its probe, a name of the pattern no
// index has. A plain indexer user can't read its own index permissions
// (OpenSearch shows it only its role names), so this is the proof there
// is: the indexer refuses the search with 403 unless the user may read
// every index that exists and that name too, which a grant of only some
// of today's indices doesn't cover.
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

// ErrCollision is a setup that found an object of one of the
// connection's names that the connection did not make.
var ErrCollision = errors.New("an object of the connection's names exists in Wazuh and was not made by this connection")

// adminAPI is a client of the same API for an admin login, with a token
// of its own that nothing keeps.
func (c *v4) adminAPI(admin AdminLogin) *v4 {
	return &v4{api: c.api, creds: credentials{apiUser: admin.APIUser, apiPassword: admin.APIPassword, rev: "admin"},
		tokens: newTokenCache(c.tokens.now), admin: true}
}

func (c *v4) adminIndexer(admin AdminLogin) *v4 {
	return &v4{indexer: c.indexer, creds: credentials{indexerUser: admin.IndexerUser, indexerPassword: admin.IndexerPassword}, admin: true}
}

// named is an item of the security lists: policies, roles, users.
type named struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Policies []int  `json:"policies"`
	Roles    []int  `json:"roles"`
}

func (n named) label() string {
	if n.Username != "" {
		return n.Username
	}
	return n.Name
}

// listAll reads a whole security list, page by page.
func (c *v4) listAll(ctx context.Context, path string) (map[string]named, error) {
	out := map[string]named{}
	for offset := 0; ; {
		q := url.Values{}
		q.Set("limit", "500")
		q.Set("offset", strconv.Itoa(offset))
		env, err := c.call(ctx, http.MethodGet, path, q, nil, false)
		if err != nil {
			return nil, err
		}
		var d itemsData
		var items []named
		if json.Unmarshal(env.Data, &d) != nil || (len(d.Affected) > 0 && json.Unmarshal(d.Affected, &items) != nil) {
			return nil, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "a list of the security settings can't be read"}
		}
		for _, it := range items {
			out[it.label()] = it
		}
		offset += len(items)
		if len(items) == 0 || offset >= d.Total {
			return out, nil
		}
	}
}

// createdID is the id of the item an answer created.
func createdID(env *envelope) (int, error) {
	var d itemsData
	var items []named
	if json.Unmarshal(env.Data, &d) != nil || json.Unmarshal(d.Affected, &items) != nil || len(items) != 1 {
		return 0, &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the answer names no new item"}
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

// indexerExists reports whether an object of the indexer's security API
// is there.
func (c *v4) indexerExists(ctx context.Context, kind, name string) (bool, error) {
	status, err := c.indexerCall(ctx, http.MethodGet, "/_plugins/_security/api/"+kind+"/"+url.PathEscape(name), nil, nil, c.indexerAuth(), nil)
	if status == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

func (c *v4) SetUp(ctx context.Context, admin AdminLogin, plan SetupPlan, record Recorder) ([]SetupStep, error) {
	roles := v4Roles(plan.Suffix)
	owned := plan.Owned
	var steps []SetupStep
	add := func(target, what, done string, err error) {
		st := SetupStep{Target: target, What: what, Done: done}
		if err != nil {
			st.Done, st.Error = "", err.Error()
		}
		steps = append(steps, st)
	}
	fail := func(target, what string, err error) ([]SetupStep, error) {
		add(target, what, "", err)
		return steps, err
	}
	save := func(user *SetupUser) error {
		if err := record(owned, user); err != nil {
			return fmt.Errorf("NeoDesk could not save what the setup did: %w", err)
		}
		return nil
	}

	// First every lookup, on both sides: nothing is written while an
	// object of our names belongs to someone else
	var api *v4
	var policies, roleList, users map[string]named
	if admin.APIUser != "" {
		api = c.adminAPI(admin)
		if err := api.Login(ctx); err != nil {
			return fail(TargetAPI, "admin sign-in", err)
		}
		if err := api.knowsRole(ctx, roles.API); err != nil {
			return fail(TargetAPI, "role "+roles.API.Name, err)
		}
		var err error
		if policies, err = api.listAll(ctx, "/security/policies"); err != nil {
			return fail(TargetAPI, "policies", err)
		}
		if roleList, err = api.listAll(ctx, "/security/roles"); err != nil {
			return fail(TargetAPI, "roles", err)
		}
		if users, err = api.listAll(ctx, "/security/users"); err != nil {
			return fail(TargetAPI, "users", err)
		}
	}
	var idx *v4
	idxExists := map[string]bool{}
	if admin.IndexerUser != "" {
		idx = c.adminIndexer(admin)
		for _, kind := range []string{"roles", "internalusers", "rolesmapping"} {
			ok, err := idx.indexerExists(ctx, kind, roles.Indexer.Name)
			if err != nil {
				return fail(TargetIndexer, "admin sign-in", err)
			}
			idxExists[kind] = ok
		}
	}
	collisions := false
	collide := func(target, what string) {
		collisions = true
		steps = append(steps, SetupStep{Target: target, What: what, Error: "exists in Wazuh and was not made by this connection"})
	}
	if api != nil {
		mine := map[string]int{}
		if owned.API != nil {
			for _, p := range owned.API.Policies {
				mine["policy "+p.Name] = p.ID
			}
			if owned.API.Role != nil {
				mine["role "+owned.API.Role.Name] = owned.API.Role.ID
			}
			if owned.API.User != nil {
				mine["user "+owned.API.User.Name] = owned.API.User.ID
			}
		}
		check := func(kind string, list map[string]named, name string) {
			if found, ok := list[name]; ok {
				if id, rec := mine[kind+" "+name]; !rec || id != found.ID {
					collide(TargetAPI, kind+" "+name)
				}
			}
		}
		for _, p := range roles.API.Policies {
			check("policy", policies, p.Name)
		}
		check("role", roleList, roles.API.Name)
		check("user", users, ObjectName(plan.Suffix, ""))
	}
	if idx != nil {
		var rec OwnedIndexer
		if owned.Indexer != nil {
			rec = *owned.Indexer
		}
		name := roles.Indexer.Name
		if idxExists["roles"] && rec.Role != name {
			collide(TargetIndexer, "role "+name)
		}
		if idxExists["rolesmapping"] && rec.Mapping != name {
			collide(TargetIndexer, "role mapping "+name)
		}
		if idxExists["internalusers"] && rec.User != name {
			collide(TargetIndexer, "user "+name)
		}
	}
	if collisions {
		return steps, ErrCollision
	}

	if api != nil {
		if owned.API == nil {
			owned.API = &OwnedAPI{}
		}
		var policyIDs []int
		for _, p := range roles.API.Policies {
			what := "policy " + p.Name
			body := map[string]any{"actions": p.Actions, "resources": p.Resources, "effect": "allow"}
			if found, ok := policies[p.Name]; ok {
				if _, err := api.call(ctx, http.MethodPut, "/security/policies/"+strconv.Itoa(found.ID), nil, map[string]any{"policy": body}, false); err != nil {
					return fail(TargetAPI, what, err)
				}
				add(TargetAPI, what, "updated", nil)
				policyIDs = append(policyIDs, found.ID)
				continue
			}
			env, err := api.call(ctx, http.MethodPost, "/security/policies", nil, map[string]any{"name": p.Name, "policy": body}, false)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			id, err := createdID(env)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			owned.API.Policies = append(dropObject(owned.API.Policies, p.Name), OwnedObject{Name: p.Name, ID: id})
			add(TargetAPI, what, "created", nil)
			if err := save(nil); err != nil {
				return fail(TargetAPI, what, err)
			}
			policyIDs = append(policyIDs, id)
		}

		what := "role " + roles.API.Name
		role, ok := roleList[roles.API.Name]
		if ok {
			add(TargetAPI, what, "kept", nil)
		} else {
			env, err := api.call(ctx, http.MethodPost, "/security/roles", nil, map[string]any{"name": roles.API.Name}, false)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			id, err := createdID(env)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			role = named{ID: id, Name: roles.API.Name}
			owned.API.Role = &OwnedObject{Name: role.Name, ID: id}
			add(TargetAPI, what, "created", nil)
			if err := save(nil); err != nil {
				return fail(TargetAPI, what, err)
			}
		}
		// The role holds exactly the connection's policies
		if link, unlink := diffIDs(role.Policies, policyIDs); len(link)+len(unlink) > 0 {
			rp := "/security/roles/" + strconv.Itoa(role.ID) + "/policies"
			if len(link) > 0 {
				if _, err := api.call(ctx, http.MethodPost, rp, url.Values{"policy_ids": {ids(link)}}, nil, false); err != nil {
					return fail(TargetAPI, "policies of "+what, err)
				}
				add(TargetAPI, "policies of "+what, "linked", nil)
			}
			if len(unlink) > 0 {
				if _, err := api.call(ctx, http.MethodDelete, rp, url.Values{"policy_ids": {ids(unlink)}}, nil, false); err != nil {
					return fail(TargetAPI, "other policies of "+what, err)
				}
				add(TargetAPI, "other policies of "+what, "unlinked", nil)
			}
		}

		userName := ObjectName(plan.Suffix, "")
		what = "user " + userName
		user, ok := users[userName]
		if ok {
			if _, err := api.call(ctx, http.MethodPut, "/security/users/"+strconv.Itoa(user.ID), nil, map[string]any{"password": plan.APIPassword}, false); err != nil {
				return fail(TargetAPI, what, err)
			}
			add(TargetAPI, what, "updated", nil)
		} else {
			env, err := api.call(ctx, http.MethodPost, "/security/users", nil, map[string]any{"username": userName, "password": plan.APIPassword}, false)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			id, err := createdID(env)
			if err != nil {
				return fail(TargetAPI, what, err)
			}
			user = named{ID: id, Username: userName}
			owned.API.User = &OwnedObject{Name: userName, ID: id}
			add(TargetAPI, what, "created", nil)
		}
		if err := save(&SetupUser{Target: TargetAPI, Name: userName}); err != nil {
			return fail(TargetAPI, what, err)
		}
		// The user holds exactly the connection's role
		if link, unlink := diffIDs(user.Roles, []int{role.ID}); len(link)+len(unlink) > 0 {
			ur := "/security/users/" + strconv.Itoa(user.ID) + "/roles"
			if len(link) > 0 {
				if _, err := api.call(ctx, http.MethodPost, ur, url.Values{"role_ids": {ids(link)}}, nil, false); err != nil {
					return fail(TargetAPI, "role of "+what, err)
				}
				add(TargetAPI, "role of "+what, "linked", nil)
			}
			if len(unlink) > 0 {
				if _, err := api.call(ctx, http.MethodDelete, ur, url.Values{"role_ids": {ids(unlink)}}, nil, false); err != nil {
					return fail(TargetAPI, "other roles of "+what, err)
				}
				add(TargetAPI, "other roles of "+what, "unlinked", nil)
			}
		}
	}

	if idx != nil {
		name := roles.Indexer.Name
		if owned.Indexer == nil {
			owned.Indexer = &OwnedIndexer{}
		}
		put := func(what, path string, body any) error {
			var res struct {
				Status string `json:"status"`
			}
			if _, err := idx.indexerCall(ctx, http.MethodPut, "/_plugins/_security/api/"+path, nil, body, idx.indexerAuth(), &res); err != nil {
				add(TargetIndexer, what, "", err)
				return err
			}
			done := "updated"
			if strings.EqualFold(res.Status, "CREATED") {
				done = "created"
			}
			add(TargetIndexer, what, done, nil)
			return nil
		}
		patterns := make([]string, 0, len(roles.Indexer.Indices))
		for _, p := range roles.Indexer.Indices {
			patterns = append(patterns, p.Pattern)
		}
		if err := put("role "+name, "roles/"+url.PathEscape(name), map[string]any{
			"description":         "NeoDesk reads alerts and states",
			"cluster_permissions": roles.Indexer.Cluster,
			"index_permissions":   []map[string]any{{"index_patterns": patterns, "allowed_actions": roles.Indexer.Actions}},
		}); err != nil {
			return steps, err
		}
		owned.Indexer.Role = name
		if err := save(nil); err != nil {
			return fail(TargetIndexer, "role "+name, err)
		}
		if err := put("user "+name, "internalusers/"+url.PathEscape(name), map[string]any{
			"password":      plan.IndexerPassword,
			"backend_roles": []string{},
			"description":   "NeoDesk reads alerts and states",
		}); err != nil {
			return steps, err
		}
		owned.Indexer.User = name
		if err := save(&SetupUser{Target: TargetIndexer, Name: name}); err != nil {
			return fail(TargetIndexer, "user "+name, err)
		}
		if err := put("role mapping "+name, "rolesmapping/"+url.PathEscape(name), map[string]any{"users": []string{name}}); err != nil {
			return steps, err
		}
		owned.Indexer.Mapping = name
		if err := save(nil); err != nil {
			return fail(TargetIndexer, "role mapping "+name, err)
		}
	}
	return steps, nil
}

func dropObject(list []OwnedObject, name string) []OwnedObject {
	out := list[:0:0]
	for _, o := range list {
		if o.Name != name {
			out = append(out, o)
		}
	}
	return out
}

// diffIDs is what to link and what to unlink so have becomes want.
func diffIDs(have, want []int) (link, unlink []int) {
	h := map[int]bool{}
	for _, v := range have {
		h[v] = true
	}
	w := map[int]bool{}
	for _, v := range want {
		w[v] = true
		if !h[v] {
			link = append(link, v)
		}
	}
	for _, v := range have {
		if !w[v] {
			unlink = append(unlink, v)
		}
	}
	sort.Ints(link)
	sort.Ints(unlink)
	return link, unlink
}

// knowsRole checks every permission of the role against the actions the
// server knows and the kinds of resource each takes: Wazuh stores a
// policy with an action it does not know without a word.
func (c *v4) knowsRole(ctx context.Context, role APIRole) error {
	env, err := c.call(ctx, http.MethodGet, "/security/actions", nil, nil, false)
	if err != nil {
		return err
	}
	var actions map[string]struct {
		Resources []string `json:"resources"`
	}
	if err := json.Unmarshal(env.Data, &actions); err != nil || len(actions) == 0 {
		return &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "the list of actions can't be read"}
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
		return &RequestError{Target: TargetAPI, Kind: KindInvalid, Status: http.StatusOK, Message: "this Wazuh does not know " + strings.Join(unknown, ", ")}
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

// Teardown removes what Owned names, after checking on the API that each
// id still carries the recorded name: an object someone renamed or
// replaced is left alone and reported.
func (c *v4) Teardown(ctx context.Context, admin AdminLogin, owned Owned, record Recorder) ([]SetupStep, error) {
	var steps []SetupStep
	add := func(target, what, done string, err error) {
		st := SetupStep{Target: target, What: what, Done: done}
		if err != nil {
			st.Done, st.Error = "", err.Error()
		}
		steps = append(steps, st)
	}
	save := func() error {
		if err := record(owned, nil); err != nil {
			return fmt.Errorf("NeoDesk could not save what the removal did: %w", err)
		}
		return nil
	}
	if owned.API != nil && admin.APIUser != "" {
		api := c.adminAPI(admin)
		if err := api.Login(ctx); err != nil {
			add(TargetAPI, "admin sign-in", "", err)
			return steps, err
		}
		type item struct {
			kind, list, param string
			obj               OwnedObject
			drop              func()
		}
		var items []item
		if u := owned.API.User; u != nil {
			items = append(items, item{"user", "/security/users", "user_ids", *u, func() { owned.API.User = nil }})
		}
		if r := owned.API.Role; r != nil {
			items = append(items, item{"role", "/security/roles", "role_ids", *r, func() { owned.API.Role = nil }})
		}
		for _, p := range owned.API.Policies {
			name := p.Name
			items = append(items, item{"policy", "/security/policies", "policy_ids", p, func() { owned.API.Policies = dropObject(owned.API.Policies, name) }})
		}
		for _, it := range items {
			what := it.kind + " " + it.obj.Name
			q := url.Values{it.param: {strconv.Itoa(it.obj.ID)}}
			env, err := api.call(ctx, http.MethodGet, it.list, q, nil, false)
			var re *RequestError
			if errors.As(err, &re) && re.Kind == KindFailed && (re.Code == 5001 || re.Code == 4002 || re.Code == 4007) {
				it.drop()
				add(TargetAPI, what, "gone", nil)
				if err := save(); err != nil {
					return steps, err
				}
				continue
			}
			if err != nil {
				add(TargetAPI, what, "", err)
				return steps, err
			}
			var d itemsData
			var found []named
			if json.Unmarshal(env.Data, &d) != nil || json.Unmarshal(d.Affected, &found) != nil || len(found) != 1 || found[0].label() != it.obj.Name {
				add(TargetAPI, what, "", errors.New("the id now carries another name; left alone"))
				continue
			}
			if _, err := api.call(ctx, http.MethodDelete, it.list, q, nil, false); err != nil {
				add(TargetAPI, what, "", err)
				return steps, err
			}
			it.drop()
			add(TargetAPI, what, "removed", nil)
			if err := save(); err != nil {
				return steps, err
			}
		}
	}
	if owned.Indexer != nil && admin.IndexerUser != "" {
		idx := c.adminIndexer(admin)
		for _, it := range []struct {
			kind, what string
			name       *string
		}{
			{"internalusers", "user", &owned.Indexer.User},
			{"rolesmapping", "role mapping", &owned.Indexer.Mapping},
			{"roles", "role", &owned.Indexer.Role},
		} {
			if *it.name == "" {
				continue
			}
			what := it.what + " " + *it.name
			status, err := idx.indexerCall(ctx, http.MethodDelete, "/_plugins/_security/api/"+it.kind+"/"+url.PathEscape(*it.name), nil, nil, idx.indexerAuth(), nil)
			switch {
			case status == http.StatusNotFound:
				add(TargetIndexer, what, "gone", nil)
			case err != nil:
				add(TargetIndexer, what, "", err)
				return steps, err
			default:
				add(TargetIndexer, what, "removed", nil)
			}
			*it.name = ""
			if err := save(); err != nil {
				return steps, err
			}
		}
	}
	return steps, nil
}
