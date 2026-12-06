package wazuh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	// Audit writes an entry the server makes on its own (a connection
	// deleted with its organization); nil writes none.
	Audit func(ctx context.Context, action, details string)
	Now   func() time.Time
}

// Service keeps the connections and makes their clients.
type Service struct {
	o       Options
	metrics *metrics
	tokens  *tokenCache

	mu      sync.Mutex
	buckets map[string]*bucket
}

// New makes the service. Call Ensure on the database first.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Guard == nil {
		o.Guard = func() *integrations.Guard { return integrations.DefaultGuard }
	}
	s := &Service{o: o, metrics: newMetrics(), buckets: map[string]*bucket{}}
	s.tokens = newTokenCache(o.Now)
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

func (s *Service) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.buckets, id)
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

func (s *Service) seal(c *Connection, field, value string) (string, error) {
	if s.o.Box == nil {
		return "", integrations.ErrNoKey
	}
	return s.o.Box.Seal(sealKind, c.ID, field, value)
}

// Client is the connection's client, signed in with its users. Its API
// token is kept between calls, by address, user and password. Only Wazuh
// 4.x has a client so far; the version the last test found picks it once
// there are more.
func (s *Service) Client(c *Connection) (Client, error) { return s.client(c, s.tokens) }

// privateClient signs in afresh and keeps its token to itself: the test
// sees the role as it is now, and the setup's admin login is never mixed
// with the connection's.
func (s *Service) privateClient(c *Connection) (*v4, error) {
	return s.client(c, newTokenCache(s.o.Now))
}

func (s *Service) client(c *Connection, tokens *tokenCache) (*v4, error) {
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
	cl := &v4{api: api, tokens: tokens, creds: credentials{
		apiUser: c.APIUser, apiPassword: apiPassword, indexerUser: c.IndexerUser, indexerPassword: indexerPassword,
		rev: credentialRev(c.APIPasswordSealed, c.IndexerPasswordSealed),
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

// ErrBusy is a change refused because a setup or a removal is working on
// the connection.
var ErrBusy = errors.New("wazuh: a setup is working on the connection")

// Input is what a connection is made or changed from; a nil member stays
// as it is (on create: its default).
type Input struct {
	// Scope and OrgID are set when the connection is made; a change
	// later is refused.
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
	// LastTestOK is true when no stage of the last test failed.
	LastTestOK bool `json:"last_test_ok"`
	// SetupObjects are the objects the setup made in Wazuh.
	SetupObjects Owned `json:"setup_objects"`
	// SetupRunning is true while a setup or a removal works on it.
	SetupRunning bool            `json:"setup_running"`
	CreatedBy    string          `json:"created_by"`
	CreatedAt    httpx.MilliTime `json:"created_at"`
	UpdatedAt    httpx.MilliTime `json:"updated_at"`
}

// ViewOf is the connection as it is answered.
func (s *Service) ViewOf(c *Connection) View {
	return View{
		ID: c.ID, Scope: c.Scope, OrgID: c.OrgID, Name: c.Name, Enabled: c.Enabled, APIURL: c.APIURL, APIUser: c.APIUser,
		APIPassword: integrations.Masked(c.APIPasswordSealed), IndexerURL: c.IndexerURL, IndexerUser: c.IndexerUser,
		IndexerPassword: integrations.Masked(c.IndexerPasswordSealed), CACerts: c.CACerts, DashboardURL: c.DashboardURL,
		MinLevel: c.MinLevel, Sync: c.Sync, Budget: c.Budget, Version: c.Version, ClusterName: c.ClusterName,
		DetectedAt: httpx.MilliTime(c.DetectedMS), LastTestAt: httpx.MilliTime(c.LastTestMS), LastTestOK: c.LastTestOK,
		SetupObjects: c.Owned, SetupRunning: c.LockUntilMS > s.o.Now().UnixMilli(),
		CreatedBy: c.CreatedBy, CreatedAt: httpx.MilliTime(c.CreatedMS), UpdatedAt: httpx.MilliTime(c.UpdatedMS),
	}
}

// userName is what Wazuh's API and indexer take as a user name.
var userName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// apply puts the input on the connection and checks the result. It
// reports the changed fields by name, a password as its field's name,
// never its value. creating is false for a change: scope and
// organization are then refused.
func (s *Service) apply(ctx context.Context, c *Connection, in Input, creating bool) ([]string, error) {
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
		sealed, err := s.seal(c, field, *src)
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
	if !creating {
		if (in.Scope != nil && *in.Scope != c.Scope) || (in.OrgID != nil && strings.TrimSpace(*in.OrgID) != c.OrgID) {
			return nil, invalid("scope", "The scope and the organization of a connection can't change: make a new connection.")
		}
	} else {
		if in.Scope != nil {
			if *in.Scope != ScopeServer && *in.Scope != ScopeOrganization {
				return nil, invalid("scope", "The scope is server or organization.")
			}
			c.Scope = *in.Scope
		}
		if err := text("org_id", &c.OrgID, in.OrgID, 100); err != nil {
			return nil, err
		}
		switch c.Scope {
		case ScopeServer:
			if c.OrgID != "" {
				return nil, invalid("org_id", "A connection of the server has no organization.")
			}
		case ScopeOrganization:
			var one int
			if c.OrgID == "" || s.o.DB.QueryRow(ctx, `SELECT 1 FROM organizations WHERE id = ?`, c.OrgID).Scan(&one) != nil {
				return nil, invalid("org_id", "Pick an organization that exists.")
			}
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
		if *u.dst != "" && !userName.MatchString(*u.dst) {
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
		Revision:  1,
		CreatedBy: by, CreatedMS: now, UpdatedMS: now,
	}
	if _, err := s.apply(ctx, c, in, true); err != nil {
		return nil, err
	}
	if err := insertConnection(ctx, s.o.DB, c); err != nil {
		return nil, err
	}
	return c, nil
}

// Update changes a connection and answers the changed fields' names. It
// is refused while a setup works on the connection, and when the row
// changed between reading and writing (ErrChanged).
func (s *Service) Update(ctx context.Context, id string, in Input) (*Connection, []string, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	now := s.o.Now().UnixMilli()
	if c.LockUntilMS > now {
		return nil, nil, ErrBusy
	}
	changed, err := s.apply(ctx, c, in, false)
	if err != nil {
		return nil, nil, err
	}
	if len(changed) == 0 {
		return c, nil, nil
	}
	c.UpdatedMS = now
	if err := updateSettings(ctx, s.o.DB, c, now); err != nil {
		return nil, nil, err
	}
	return c, changed, nil
}

// DeleteResult is what deleting a connection did.
type DeleteResult struct {
	// Deleted is the connection's id, "" when it is still there because
	// removing its objects from Wazuh failed.
	Deleted string      `json:"deleted"`
	Steps   []SetupStep `json:"steps"`
	// LeftInWazuh are the objects the setup made that stay in Wazuh.
	LeftInWazuh []string `json:"left_in_wazuh"`
	Error       string   `json:"error"`
}

// Delete removes a connection. With an admin login it first removes the
// objects its setup made from Wazuh; when that fails the connection stays
// with what is left recorded. Without one, those objects stay in Wazuh
// and the result names them.
func (s *Service) Delete(ctx context.Context, id string, admin AdminLogin) (*Connection, *DeleteResult, error) {
	c, err := loadConnection(ctx, s.o.DB, id)
	if err != nil {
		return nil, nil, err
	}
	res := &DeleteResult{Steps: []SetupStep{}, LeftInWazuh: []string{}}
	now := s.o.Now()
	claim := now.Add(setupClaim).UnixMilli()
	if err := claimSetup(ctx, s.o.DB, id, now.UnixMilli(), claim); err != nil {
		return nil, nil, ErrBusy
	}
	defer releaseSetup(context.WithoutCancel(ctx), s.o.DB, id, claim)
	if !admin.Empty() && !c.Owned.IsEmpty() {
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupDeadline)
		defer cancel()
		cl, err := s.privateClient(c)
		if err != nil {
			return nil, nil, err
		}
		steps, terr := cl.Teardown(work, admin, c.Owned, func(owned Owned, _ *SetupUser) error {
			c.Owned = owned
			return saveSetup(work, s.o.DB, c, s.o.Now().UnixMilli())
		})
		res.Steps = append(res.Steps, steps...)
		if terr != nil {
			res.Error = terr.Error()
			res.LeftInWazuh = c.Owned.Names()
			return c, res, nil
		}
	}
	res.LeftInWazuh = c.Owned.Names()
	if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_connections WHERE id = ? AND setup_lock_until_ms = ?`, id, claim); err != nil {
		return nil, nil, err
	}
	s.forget(id)
	res.Deleted = id
	return c, res, nil
}

// PruneOrganizations deletes the connections of organizations that are
// gone, with an audit entry each that names the objects left in Wazuh.
// Organizations are deleted by the signal server, outside the console, so
// this runs every minute (Run). Two instances delete a row once.
func (s *Service) PruneOrganizations(ctx context.Context) {
	var orgs int
	if s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_connections WHERE scope = ?`, ScopeOrganization).Scan(&orgs) != nil || orgs == 0 {
		return
	}
	rows, err := s.o.DB.Query(ctx, `SELECT `+columns+` FROM wazuh_connections c WHERE c.scope = ?
		AND NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = c.org_id)`, ScopeOrganization)
	if err != nil {
		return
	}
	var gone []*Connection
	for rows.Next() {
		if c, err := scanConnection(rows); err == nil {
			gone = append(gone, c)
		}
	}
	rows.Close()
	for _, c := range gone {
		res, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_connections WHERE id = ? AND scope = ?
			AND NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = wazuh_connections.org_id)`, c.ID, ScopeOrganization)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		s.forget(c.ID)
		if s.o.Audit != nil {
			details := Label(c) + ": deleted with its organization " + c.OrgID
			if names := c.Owned.Names(); len(names) > 0 {
				details += "; left in Wazuh: " + strings.Join(names, ", ")
			}
			s.o.Audit(ctx, "wazuh_connection_deleted", details)
		}
	}
}

// Run prunes the connections of deleted organizations every minute until
// ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.PruneOrganizations(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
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

// newSuffix names a connection's objects in Wazuh: 8 random hex digits,
// so two NeoDesk servers with a connection each to one Wazuh don't meet.
func newSuffix() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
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
