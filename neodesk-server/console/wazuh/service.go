package wazuh

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// Options configure a Service.
type Options struct {
	DB *store.DB
	// Box seals the passwords; nil: none can be stored.
	Box *integrations.Box
	// Guard is the integrations' address guard, read at every use (tests
	// replace it); nil is integrations.DefaultGuard.
	Guard func() *integrations.Guard
	Now   func() time.Time
}

// Service keeps the connections and makes their clients.
type Service struct {
	o       Options
	metrics *metrics

	mu      sync.Mutex
	buckets map[string]*bucket
	tokens  map[string]*tokenCache
}

// New makes the service. Call Ensure on the database first.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Guard == nil {
		o.Guard = func() *integrations.Guard { return integrations.DefaultGuard }
	}
	s := &Service{o: o, metrics: newMetrics(), buckets: map[string]*bucket{}, tokens: map[string]*tokenCache{}}
	s.metrics.waiting = s.waiting
	return s
}

// Collector is the service's metrics.
func (s *Service) Collector() *Collector { return &Collector{m: s.metrics} }

func (s *Service) waiting() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.buckets))
	for id, b := range s.buckets {
		out[id] = b.Waiting()
	}
	return out
}

// bucketOf is the connection's bucket, at its budget.
func (s *Service) bucketOf(c *Connection) *bucket {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[c.ID]
	if b == nil {
		b = newBucket(c.Budget, s.o.Now)
		s.buckets[c.ID] = b
	} else {
		b.setRate(c.Budget)
	}
	return b
}

func (s *Service) tokensOf(id string) *tokenCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tokens[id]
	if t == nil {
		t = newTokenCache(s.o.Now)
		s.tokens[id] = t
	}
	return t
}

func (s *Service) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.buckets, id)
	delete(s.tokens, id)
}

const sealKind = "wazuh"

func (s *Service) open(c *Connection, field, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if s.o.Box == nil {
		return "", integrations.ErrNoKey
	}
	return s.o.Box.Open(sealKind, c.ID, field, sealed)
}

// Client is the connection's client, signed in with its users. Only
// Wazuh 4.x has one so far; the version the last test found picks it
// once there are more.
func (s *Service) Client(c *Connection) (Client, error) {
	apiPassword, err := s.open(c, "api_password", c.APIPasswordSealed)
	if err != nil {
		return nil, err
	}
	indexerPassword, err := s.open(c, "indexer_password", c.IndexerPasswordSealed)
	if err != nil {
		return nil, err
	}
	roots, err := CertPool(c.CACerts)
	if err != nil {
		return nil, invalid("ca_certs", "The CA certificates are not valid: "+err.Error()+".")
	}
	guard := s.o.Guard()
	b := s.bucketOf(c)
	api, err := newEndpoint(TargetAPI, c.ID, c.APIURL, guard, roots, b, s.metrics)
	if err != nil {
		return nil, invalid("api_url", err.Error())
	}
	cl := &v4{api: api, tokens: s.tokensOf(c.ID), creds: credentials{
		apiUser: c.APIUser, apiPassword: apiPassword, indexerUser: c.IndexerUser, indexerPassword: indexerPassword,
	}}
	if c.IndexerURL != "" {
		if cl.indexer, err = newEndpoint(TargetIndexer, c.ID, c.IndexerURL, guard, roots, b, s.metrics); err != nil {
			return nil, invalid("indexer_url", err.Error())
		}
	}
	return cl, nil
}

// InvalidError is a refused setting of a connection.
type InvalidError struct {
	Field   string
	Message string
}

func (e *InvalidError) Error() string { return e.Message }

func invalid(field, msg string) error { return &InvalidError{Field: field, Message: msg} }

// IsInvalid reports whether err is a refused setting.
func IsInvalid(err error) (*InvalidError, bool) {
	var e *InvalidError
	ok := errors.As(err, &e)
	return e, ok
}

// Input is what a connection is made or changed from; a nil member stays
// as it is (on create: its default).
type Input struct {
	Scope   *string `json:"scope"`
	OrgID   *string `json:"org_id"`
	Name    *string `json:"name"`
	Enabled *bool   `json:"enabled"`

	APIURL  *string `json:"api_url"`
	APIUser *string `json:"api_user"`
	// APIPassword: the mask (integrations.Mask) keeps the stored one.
	APIPassword *string `json:"api_password"`

	IndexerURL      *string `json:"indexer_url"`
	IndexerUser     *string `json:"indexer_user"`
	IndexerPassword *string `json:"indexer_password"`

	CACerts      *string `json:"ca_certs"`
	DashboardURL *string `json:"dashboard_url"`
	MinLevel     *int    `json:"min_level"`
	Budget       *int    `json:"request_budget_count"`
	Sync         *struct {
		Agents          *bool `json:"agents"`
		Alerts          *bool `json:"alerts"`
		Vulnerabilities *bool `json:"vulnerabilities"`
		SCA             *bool `json:"sca"`
		Inventory       *bool `json:"inventory"`
	} `json:"sync"`
}

// View is a connection as the routes answer it: the passwords masked.
type View struct {
	ID              string       `json:"id"`
	Scope           string       `json:"scope"`
	OrgID           string       `json:"org_id"`
	Name            string       `json:"name"`
	Enabled         bool         `json:"enabled"`
	APIURL          string       `json:"api_url"`
	APIUser         string       `json:"api_user"`
	APIPassword     string       `json:"api_password"`
	IndexerURL      string       `json:"indexer_url"`
	IndexerUser     string       `json:"indexer_user"`
	IndexerPassword string       `json:"indexer_password"`
	CACerts         string       `json:"ca_certs"`
	DashboardURL    string       `json:"dashboard_url"`
	MinLevel        int          `json:"min_level"`
	Sync            SyncSwitches `json:"sync"`
	Budget          int          `json:"request_budget_count"`
	// Version and ClusterName are what the last test found; "" before.
	Version     string `json:"version"`
	ClusterName string `json:"cluster_name"`
	// DetectedAt and LastTestAt are null before the first test.
	DetectedAt httpx.MilliTime `json:"detected_at"`
	LastTestAt httpx.MilliTime `json:"last_test_at"`
	LastTestOK bool            `json:"last_test_ok"`
	CreatedBy  string          `json:"created_by"`
	CreatedAt  httpx.MilliTime `json:"created_at"`
	UpdatedAt  httpx.MilliTime `json:"updated_at"`
}

// ViewOf is the connection as it is answered.
func ViewOf(c *Connection) View {
	return View{
		ID: c.ID, Scope: c.Scope, OrgID: c.OrgID, Name: c.Name, Enabled: c.Enabled, APIURL: c.APIURL, APIUser: c.APIUser,
		APIPassword: integrations.Masked(c.APIPasswordSealed), IndexerURL: c.IndexerURL, IndexerUser: c.IndexerUser,
		IndexerPassword: integrations.Masked(c.IndexerPasswordSealed), CACerts: c.CACerts, DashboardURL: c.DashboardURL,
		MinLevel: c.MinLevel, Sync: c.Sync, Budget: c.Budget, Version: c.Version, ClusterName: c.ClusterName,
		DetectedAt: httpx.MilliTime(c.DetectedMS), LastTestAt: httpx.MilliTime(c.LastTestMS), LastTestOK: c.LastTestOK,
		CreatedBy: c.CreatedBy, CreatedAt: httpx.MilliTime(c.CreatedMS), UpdatedAt: httpx.MilliTime(c.UpdatedMS),
	}
}

// userName is what Wazuh's API and indexer take as a user name.
var userName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// reservedUsers are the users of a stock Wazuh install. NeoDesk never
// takes one of them as its own: the setup would give it a new password
// and the role of NeoDesk.
var reservedUsers = map[string]bool{
	"wazuh": true, "wazuh-wui": true, "admin": true, "kibanaserver": true, "kibanaro": true, "logstash": true,
	"readall": true, "snapshotrestore": true, "anomalyadmin": true,
}

// DefaultUser is the name the API and indexer users get when none is set.
const DefaultUser = "neodesk"

// apply puts the input on the connection and checks the result. It
// reports the changed fields by name, a password as its field's name,
// never its value.
func (s *Service) apply(ctx context.Context, c *Connection, in Input) ([]string, error) {
	var changed []string
	text := func(field string, dst *string, src *string, max int) error {
		if src == nil {
			return nil
		}
		v := strings.TrimSpace(*src)
		if strings.ContainsAny(v, "\r\n\x00") || len([]rune(v)) > max {
			return invalid(field, "The "+field+" is not valid.")
		}
		if v != *dst {
			*dst = v
			changed = append(changed, field)
		}
		return nil
	}
	flag := func(field string, dst *bool, src *bool) {
		if src != nil && *src != *dst {
			*dst = *src
			changed = append(changed, field)
		}
	}
	address := func(field string, dst *string, src *string, required bool) error {
		if err := text(field, dst, src, 500); err != nil {
			return err
		}
		if *dst == "" {
			if required {
				return invalid(field, "The "+field+" is required.")
			}
			return nil
		}
		u, err := s.o.Guard().CheckURL(*dst)
		if err != nil {
			return invalid(field, err.Error())
		}
		if field != "dashboard_url" && u.Scheme != "https" {
			return invalid(field, "Wazuh's API and indexer are reached over https:// only: the passwords would go over the network in plain text.")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return invalid(field, "The address has no query and no fragment.")
		}
		*dst = strings.TrimSuffix(u.String(), "/")
		return nil
	}
	secret := func(field string, dst *string, src *string) error {
		if src == nil || integrations.Keep(*src) {
			return nil
		}
		if *src == "" {
			if *dst != "" {
				*dst = ""
				changed = append(changed, field)
			}
			return nil
		}
		if len(*src) > 1000 || strings.ContainsAny(*src, "\r\n\x00") {
			return invalid(field, "The "+field+" is not valid.")
		}
		if s.o.Box == nil {
			return integrations.ErrNoKey
		}
		sealed, err := s.o.Box.Seal(sealKind, c.ID, field, *src)
		if err != nil {
			return err
		}
		*dst = sealed
		changed = append(changed, field)
		return nil
	}

	if err := text("name", &c.Name, in.Name, 100); err != nil {
		return nil, err
	}
	if c.Name == "" {
		return nil, invalid("name", "The name is required.")
	}
	if in.Scope != nil && *in.Scope != c.Scope {
		if *in.Scope != ScopeServer && *in.Scope != ScopeOrganization {
			return nil, invalid("scope", "The scope is server or organization.")
		}
		c.Scope = *in.Scope
		changed = append(changed, "scope")
	}
	if err := text("org_id", &c.OrgID, in.OrgID, 100); err != nil {
		return nil, err
	}
	switch c.Scope {
	case ScopeServer:
		if c.OrgID != "" {
			c.OrgID = ""
		}
	case ScopeOrganization:
		var one int
		if c.OrgID == "" || s.o.DB.QueryRow(ctx, `SELECT 1 FROM organizations WHERE id = ?`, c.OrgID).Scan(&one) != nil {
			return nil, invalid("org_id", "Pick an organization that exists.")
		}
	}
	flag("enabled", &c.Enabled, in.Enabled)
	if err := address("api_url", &c.APIURL, in.APIURL, true); err != nil {
		return nil, err
	}
	if err := address("indexer_url", &c.IndexerURL, in.IndexerURL, false); err != nil {
		return nil, err
	}
	if err := address("dashboard_url", &c.DashboardURL, in.DashboardURL, false); err != nil {
		return nil, err
	}
	for _, u := range []struct {
		field string
		dst   *string
		src   *string
	}{{"api_user", &c.APIUser, in.APIUser}, {"indexer_user", &c.IndexerUser, in.IndexerUser}} {
		if err := text(u.field, u.dst, u.src, 64); err != nil {
			return nil, err
		}
		if *u.dst == "" {
			*u.dst = DefaultUser
		}
		if !userName.MatchString(*u.dst) {
			return nil, invalid(u.field, "A user name has letters, digits, dots, dashes and underscores, at most 64.")
		}
	}
	if err := secret("api_password", &c.APIPasswordSealed, in.APIPassword); err != nil {
		return nil, err
	}
	if err := secret("indexer_password", &c.IndexerPasswordSealed, in.IndexerPassword); err != nil {
		return nil, err
	}
	if in.CACerts != nil {
		v := strings.TrimSpace(*in.CACerts)
		if len(v) > 64<<10 {
			return nil, invalid("ca_certs", "The CA certificates are longer than 64 KB.")
		}
		if _, err := CertPool(v); err != nil {
			return nil, invalid("ca_certs", "The CA certificates are not valid: "+err.Error()+".")
		}
		if v != c.CACerts {
			c.CACerts = v
			changed = append(changed, "ca_certs")
		}
	}
	if in.MinLevel != nil && *in.MinLevel != c.MinLevel {
		if *in.MinLevel < 0 || *in.MinLevel > 16 {
			return nil, invalid("min_level", "The minimum level is a number from 0 to 16.")
		}
		c.MinLevel = *in.MinLevel
		changed = append(changed, "min_level")
	}
	if in.Budget != nil && *in.Budget != c.Budget {
		if *in.Budget < 1 || *in.Budget > MaxBudget {
			return nil, invalid("request_budget_count", "The request budget is a number of requests a minute from 1 to 300.")
		}
		c.Budget = *in.Budget
		changed = append(changed, "request_budget_count")
	}
	if in.Sync != nil {
		flag("sync.agents", &c.Sync.Agents, in.Sync.Agents)
		flag("sync.alerts", &c.Sync.Alerts, in.Sync.Alerts)
		flag("sync.vulnerabilities", &c.Sync.Vulnerabilities, in.Sync.Vulnerabilities)
		flag("sync.sca", &c.Sync.SCA, in.Sync.SCA)
		flag("sync.inventory", &c.Sync.Inventory, in.Sync.Inventory)
	}
	return changed, nil
}

// Connections lists the connections, oldest first.
func (s *Service) Connections(ctx context.Context) ([]*Connection, error) {
	return listConnections(ctx, s.o.DB)
}

// Connection loads one; ErrNotFound when it is not there.
func (s *Service) Connection(ctx context.Context, id string) (*Connection, error) {
	return loadConnection(ctx, s.o.DB, id)
}

// Create makes a connection.
func (s *Service) Create(ctx context.Context, in Input, by string) (*Connection, error) {
	now := s.o.Now().UnixMilli()
	c := &Connection{
		ID: "wzc_" + uuid.NewString(), Scope: ScopeServer, Enabled: true, MinLevel: 7, Budget: DefaultBudget,
		Sync:      SyncSwitches{Agents: true, Alerts: true, Vulnerabilities: true, SCA: true, Inventory: true},
		CreatedBy: by, CreatedMS: now, UpdatedMS: now,
	}
	if _, err := s.apply(ctx, c, in); err != nil {
		return nil, err
	}
	if err := insertConnection(ctx, s.o.DB, c); err != nil {
		return nil, err
	}
	return c, nil
}

// Update changes a connection and answers the changed fields' names.
func (s *Service) Update(ctx context.Context, id string, in Input) (*Connection, []string, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	changed, err := s.apply(ctx, c, in)
	if err != nil {
		return nil, nil, err
	}
	if len(changed) == 0 {
		return c, nil, nil
	}
	c.UpdatedMS = s.o.Now().UnixMilli()
	if err := updateSettings(ctx, s.o.DB, c); err != nil {
		return nil, nil, err
	}
	return c, changed, nil
}

// Delete removes a connection.
func (s *Service) Delete(ctx context.Context, id string) (*Connection, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, err
	}
	if err := deleteConnection(ctx, s.o.DB, id); err != nil {
		return nil, err
	}
	s.forget(id)
	return c, nil
}

// password makes a password Wazuh's API takes (8 to 64 characters with
// upper and lower case, a digit and a symbol): 32 random letters and
// digits, then one of each kind.
func password() (string, error) {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 32)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", err
		}
		b[i] = letters[n.Int64()]
	}
	return string(b) + "Aa1.", nil
}

// hostOf names a connection's API host for the audit log.
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// Label names a connection in the audit log: never a password.
func Label(c *Connection) string { return c.ID + " (" + c.Name + ", " + hostOf(c.APIURL) + ")" }
