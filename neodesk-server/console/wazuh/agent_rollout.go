package wazuh

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/auditlog"
	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// Installing the Wazuh agent on a device (plan part C1; the wire format
// is in docs/wazuh-agent-job.md).
//
// InstallAgent registers the agent through the connection under the name
// <host name>-<device id>, records that NeoDesk registered it for the
// device (the proof "registered", W60), seals its key into
// wazuh_enrolments and has the fleet queue one wazuh_agent task for the
// device. The fleet adds the enrolment while it seals the heartbeat
// answer for the device (Enrolment) and tells the service of every
// answer (RunAnswered): an answer that names the agent deletes the key,
// and the job's state is kept in wazuh_agent_jobs.
//
//	wazuh_enrolments   one row per connection and device: the agent, its
//	                   key sealed with the integrations' Box, the task, and
//	                   when the row goes (the task's own wait)
//	wazuh_agent_jobs   one row per connection and device: the last
//	                   install, its task and run, its state and reason
//
// The key is in no answer, log line, audit entry, error or metric: it
// passes from Wazuh's answer (Registration) straight into Box.Seal, and
// out of Box.Open straight into the enrolment object of the sealed
// answer.

// The states of a device's agent (PLAN.md C2), as the device route shows
// them.
const (
	AgentMissing      = "missing"
	AgentInstalling   = "installing"
	AgentConnected    = "connected"
	AgentDisconnected = "disconnected"
	AgentOutdated     = "outdated"
	AgentFailed       = "failed"
	AgentUnmanaged    = "unmanaged"
)

// EnrolmentWait is how long a key is kept for its device: as long as the
// task waits for it (api.WazuhAgentWait).
const EnrolmentWait = 24 * time.Hour

// AgentFleet is what the fleet gives the service (main wires the API
// server in).
type AgentFleet interface {
	// Capable reports whether the device's client takes the task.
	Capable(deviceID string) bool
	// Restriction is why the device takes no fleet task, "" if it does.
	Restriction(deviceID string) string
	// Queue makes and starts a wazuh_agent task for the device.
	Queue(account, orgID, deviceID, name string, job json.RawMessage) (taskID, runID int64, err error)
}

// SetAgentFleet names the fleet; nil: no agent can be installed.
func (s *Service) SetAgentFleet(f AgentFleet) { s.fleet = f }

var rolloutTables = []struct{ sqlite, postgres string }{
	{`CREATE TABLE IF NOT EXISTS wazuh_enrolments (
			connection_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			agent_id TEXT NOT NULL,
			agent_name TEXT NOT NULL,
			key_sealed TEXT NOT NULL,
			task_id INTEGER NOT NULL DEFAULT 0,
			created_ms INTEGER NOT NULL,
			expires_ms INTEGER NOT NULL,
			PRIMARY KEY (connection_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_enrolments (
			connection_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			agent_id TEXT NOT NULL,
			agent_name TEXT NOT NULL,
			key_sealed TEXT NOT NULL,
			task_id BIGINT NOT NULL DEFAULT 0,
			created_ms BIGINT NOT NULL,
			expires_ms BIGINT NOT NULL,
			PRIMARY KEY (connection_id, device_id)
		)`},
	{`CREATE TABLE IF NOT EXISTS wazuh_agent_jobs (
			connection_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			action TEXT NOT NULL DEFAULT 'ensure',
			state TEXT NOT NULL,
			code TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT '',
			agent_id TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			task_id INTEGER NOT NULL DEFAULT 0,
			run_id INTEGER NOT NULL DEFAULT 0,
			requested_by TEXT NOT NULL DEFAULT '',
			requested_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL,
			PRIMARY KEY (connection_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS wazuh_agent_jobs (
			connection_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			org_id TEXT,
			action TEXT NOT NULL DEFAULT 'ensure',
			state TEXT NOT NULL,
			code TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT '',
			agent_id TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			task_id BIGINT NOT NULL DEFAULT 0,
			run_id BIGINT NOT NULL DEFAULT 0,
			requested_by TEXT NOT NULL DEFAULT '',
			requested_ms BIGINT NOT NULL,
			updated_ms BIGINT NOT NULL,
			PRIMARY KEY (connection_id, device_id)
		)`},
	{`CREATE INDEX IF NOT EXISTS idx_wazuh_agent_jobs_run ON wazuh_agent_jobs(run_id)`,
		`CREATE INDEX IF NOT EXISTS idx_wazuh_agent_jobs_run ON wazuh_agent_jobs(run_id)`},
}

func ensureRollout(ctx context.Context, db *store.DB) error {
	for _, t := range rolloutTables {
		if _, err := db.Exec(ctx, db.Pick(t.sqlite, t.postgres)); err != nil {
			return fmt.Errorf("wazuh: %w", err)
		}
	}
	return nil
}

// Errors of InstallAgent.
var (
	ErrNoFleet             = errors.New("wazuh: this server can't queue tasks for devices")
	ErrConnectionOff       = errors.New("wazuh: the connection is switched off")
	ErrAgentOSUnsupported  = errors.New("wazuh: NeoDesk installs the Wazuh agent on Windows and Linux only")
	ErrClientTooOld        = errors.New("wazuh: the device's NeoDesk client can't install the Wazuh agent")
	ErrAgentNotManaged     = errors.New("wazuh: the device has a Wazuh agent NeoDesk didn't install")
	ErrAgentJobBusy        = errors.New("wazuh: the device's last install is still waiting or running")
	ErrManagerAddress      = errors.New("wazuh: the manager address is not a host name or an address")
	ErrManagerVersionUnset = errors.New("wazuh: the manager's version is not known; test the connection")
)

// DeviceRestrictedError is a device the fleet sends no task.
type DeviceRestrictedError struct{ Reason string }

func (e *DeviceRestrictedError) Error() string {
	return "wazuh: the device takes no fleet task (" + e.Reason + ")"
}

// InstallRequest asks for the agent on one device.
type InstallRequest struct {
	ConnectionID string
	DeviceID     string
	// Account is the console account the task runs for (its device
	// scope holds)
	Account string
	// ManagerAddress and ManagerPort are where the agent connects; the
	// API's host and 1514 when empty
	ManagerAddress string
	ManagerPort    int
	// ManageExisting lets the job add NeoDesk's block to an agent someone
	// else installed
	ManageExisting bool
	// PublicURL is the console's address for the label neodesk.url; ""
	// leaves the label empty
	PublicURL string
}

// AgentJobView is a device's agent as the device route shows it, per
// connection.
type AgentJobView struct {
	ConnectionID   string          `json:"connection_id"`
	ConnectionName string          `json:"connection_name"`
	State          string          `json:"state"`
	Code           string          `json:"code"`
	Message        string          `json:"message"`
	AgentID        string          `json:"agent_id"`
	Version        string          `json:"version"`
	TaskID         int64           `json:"task_id"`
	RunID          int64           `json:"run_id"`
	RequestedBy    string          `json:"requested_by"`
	RequestedAt    httpx.MilliTime `json:"requested_at"`
	UpdatedAt      httpx.MilliTime `json:"updated_at"`
}

// agentJobJSON is the wazuh_agent object of the task, without the
// enrolment (docs/wazuh-agent-job.md).
type agentJobJSON struct {
	V              int               `json:"v"`
	Do             string            `json:"action"`
	Connection     string            `json:"connection"`
	Manager        agentManager      `json:"manager"`
	Packages       []AgentPackage    `json:"packages"`
	Labels         map[string]string `json:"labels"`
	AuditFile      bool              `json:"audit_file"`
	ManageExisting bool              `json:"manage_existing"`
}

type agentManager struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Version  string `json:"version"`
}

// agentNameUnsafe is what a host name loses in an agent name.
var agentNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// AgentNameFor is the name NeoDesk registers a device's agent under:
// <host name>-<device id>, the host name reduced to what Wazuh takes.
func AgentNameFor(host, deviceID string) string {
	h := strings.Trim(agentNameUnsafe.ReplaceAllString(host, "-"), "-.")
	if h == "" {
		h = "device"
	}
	if max := 128 - len(deviceID) - 1; len(h) > max {
		h = h[:max]
	}
	return h + "-" + deviceID
}

// nameFits reports whether an agent's name is the one NeoDesk gives a
// device's agent: it ends in -<device id>.
func nameFits(name, deviceID string) bool {
	return deviceID != "" && len(name) > len(deviceID)+1 && strings.HasSuffix(name, "-"+deviceID)
}

// managerHost is where agents connect by default: the API's host.
func managerHost(apiURL string) string {
	u, err := url.Parse(apiURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// validManagerAddress is a DNS name or an address, as the client checks it.
func validManagerAddress(address string) bool {
	if _, err := netip.ParseAddr(address); err == nil {
		return true
	}
	name := strings.TrimSuffix(address, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// osFamily is "windows" or "linux" of a device's OS text, "" otherwise.
func osFamily(os string) string {
	l := strings.ToLower(os)
	switch {
	case strings.Contains(l, "windows"):
		return "windows"
	case strings.Contains(l, "linux") || strings.Contains(l, "ubuntu") || strings.Contains(l, "debian") ||
		strings.Contains(l, "fedora") || strings.Contains(l, "centos") || strings.Contains(l, "red hat") || strings.Contains(l, "suse"):
		return "linux"
	}
	return ""
}

// labelValue keeps a label value to what the client takes: no XML
// characters, no control characters, at most 256 characters.
func labelValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`<>&"'`, r) {
			return -1
		}
		return r
	}, v)
	if r := []rune(v); len(r) > 256 {
		v = string(r[:256])
	}
	return v
}

// InstallAgent registers the device's agent and queues its task.
func (s *Service) InstallAgent(ctx context.Context, req InstallRequest) (*AgentJobView, error) {
	if s.fleet == nil {
		return nil, ErrNoFleet
	}
	c, err := s.usableConnection(ctx, req.ConnectionID)
	if err != nil {
		return nil, err
	}
	if !c.Enabled {
		return nil, ErrConnectionOff
	}
	d, err := s.visibleDevice(ctx, c, req.DeviceID)
	if err != nil {
		return nil, err
	}
	var osText string
	_ = s.o.DB.QueryRow(ctx, `SELECT COALESCE(os, '') FROM peers WHERE id = ?`, d.ID).Scan(&osText)
	family := osFamily(osText)
	if family == "" {
		return nil, ErrAgentOSUnsupported
	}
	if !s.fleet.Capable(d.ID) {
		return nil, ErrClientTooOld
	}
	if reason := s.fleet.Restriction(d.ID); reason != "" {
		return nil, &DeviceRestrictedError{Reason: reason}
	}
	if rep, ok := s.deviceReport(ctx, d.ID, 0); ok && rep.Installed && !rep.Managed && !req.ManageExisting {
		return nil, ErrAgentNotManaged
	}
	now := s.o.Now()
	if busy, err := s.jobBusy(ctx, c.ID, d.ID, now); err != nil {
		return nil, err
	} else if busy {
		return nil, ErrAgentJobBusy
	}
	address := req.ManagerAddress
	if address == "" {
		address = managerHost(c.APIURL)
	}
	if !validManagerAddress(address) {
		return nil, ErrManagerAddress
	}
	port := req.ManagerPort
	if port == 0 {
		port = 1514
	}
	if port < 1 || port > 65535 {
		return nil, ErrManagerAddress
	}
	cl, err := s.clientFor(c)
	if err != nil {
		return nil, err
	}
	info, err := cl.Info(ctx)
	if err != nil {
		return nil, err
	}
	v := info.Version
	if v.IsZero() {
		return nil, ErrManagerVersionUnset
	}
	if why := cl.Supported(v); why != "" {
		return nil, errors.New("wazuh: " + why)
	}
	packages, err := s.AgentPackages(ctx, v, family)
	if err != nil {
		return nil, err
	}
	reg, err := s.registerFor(ctx, c, cl, d)
	if err != nil {
		return nil, err
	}
	sealed, err := s.o.Box.Seal(sealKind, c.ID+"/"+d.ID, "enrolment_key", reg.Key)
	reg.Key = ""
	if err != nil {
		return nil, err
	}
	job := agentJobJSON{V: 1, Do: "ensure", Connection: c.ID,
		Manager:  agentManager{Address: address, Port: port, Protocol: "tcp", Version: v.String()},
		Packages: packages, Labels: map[string]string{"neodesk.device_id": d.ID}, AuditFile: true, ManageExisting: req.ManageExisting}
	if u := strings.TrimRight(req.PublicURL, "/"); strings.HasPrefix(u, "https://") {
		job.Labels["neodesk.url"] = labelValue(u + "/devices?open=" + d.ID)
	}
	if d.OrgID != "" {
		job.Labels["neodesk.org"] = labelValue(d.OrgID)
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return nil, err
	}
	nowMS := now.UnixMilli()
	// The enrolment is there before the task, so the device's first
	// answer finds it
	if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_enrolments WHERE connection_id = ? AND device_id = ?`, c.ID, d.ID); err != nil {
		return nil, err
	}
	if _, err := s.o.DB.Exec(ctx, `INSERT INTO wazuh_enrolments (connection_id, device_id, org_id, agent_id, agent_name, key_sealed, created_ms, expires_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, c.ID, d.ID, nullable(d.OrgID), reg.ID, reg.Name, sealed, nowMS, nowMS+EnrolmentWait.Milliseconds()); err != nil {
		return nil, err
	}
	taskID, runID, err := s.fleet.Queue(req.Account, d.OrgID, d.ID, "Install the Wazuh agent", raw)
	if err != nil {
		_, _ = s.o.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM wazuh_enrolments WHERE connection_id = ? AND device_id = ?`, c.ID, d.ID)
		return nil, err
	}
	_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_enrolments SET task_id = ? WHERE connection_id = ? AND device_id = ?`, taskID, c.ID, d.ID)
	if _, err := s.o.DB.Exec(ctx, `DELETE FROM wazuh_agent_jobs WHERE connection_id = ? AND device_id = ?`, c.ID, d.ID); err != nil {
		return nil, err
	}
	if _, err := s.o.DB.Exec(ctx, `INSERT INTO wazuh_agent_jobs (connection_id, device_id, org_id, action, state, agent_id, version, task_id, run_id,
		requested_by, requested_ms, updated_ms) VALUES (?, ?, ?, 'ensure', ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, d.ID, nullable(d.OrgID), AgentInstalling, reg.ID, v.String(), taskID, runID, req.Account, nowMS, nowMS); err != nil {
		return nil, err
	}
	return s.jobView(ctx, c, d.ID)
}

// registerFor gives the device's agent: the one NeoDesk registered for it
// before, while Wazuh still has it, else a new one. An agent of the name
// that NeoDesk didn't register for this device is never taken.
func (s *Service) registerFor(ctx context.Context, c *Connection, cl Client, d device) (*Registration, error) {
	name := AgentNameFor(d.Host, d.ID)
	known, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND registered_device_id = ? AND gone_ms = 0 ORDER BY first_seen_ms DESC`, c.ID, d.ID)
	if err != nil {
		return nil, err
	}
	for _, a := range known {
		if reg, err := cl.AgentKey(ctx, a.AgentID, a.Name); err == nil {
			return reg, s.recordRegistration(ctx, c, cl, reg, d.ID)
		}
	}
	reg, err := cl.RegisterAgent(ctx, name)
	if errors.Is(err, ErrAgentNameTaken) {
		page, lerr := cl.Agents(ctx, AgentQuery{Name: name, Limit: 1})
		if lerr != nil || len(page.Agents) != 1 {
			return nil, ErrAgentNameTaken
		}
		row, rerr := loadAgent(ctx, s.o.DB, c.ID, page.Agents[0].ID)
		if rerr != nil || row.RegisteredDeviceID != d.ID {
			// Someone else's agent of that name
			return nil, ErrAgentNameTaken
		}
		reg, err = cl.AgentKey(ctx, row.AgentID, name)
	}
	if err != nil {
		return nil, err
	}
	if c.AgentGroup != "" {
		if err := cl.AssignAgentGroup(ctx, reg.ID, c.AgentGroup); err != nil {
			return nil, err
		}
	}
	return reg, s.recordRegistration(ctx, c, cl, reg, d.ID)
}

// recordRegistration stores the registered agent with the device as its
// registered device and links it at once.
func (s *Service) recordRegistration(ctx context.Context, c *Connection, cl Client, reg *Registration, deviceID string) error {
	row := AgentRow{AgentID: reg.ID, Name: reg.Name, Status: "never_connected", Groups: []string{}}
	if page, err := cl.Agents(ctx, AgentQuery{IDs: []string{reg.ID}, Limit: 1}); err == nil && len(page.Agents) == 1 {
		if clean, ok := cleanAgent(page.Agents[0]); ok {
			row = clean
		}
	}
	nowMS := s.o.Now().UnixMilli()
	err := s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		old, err := loadAgent(ctx, tx, c.ID, reg.ID)
		switch {
		case errors.Is(err, ErrAgentNotFound):
		case err != nil:
			return err
		case old.RegisteredMS != 0 && row.RegisteredMS != 0 && old.RegisteredMS != row.RegisteredMS:
			// Wazuh gave the id to a new registration: the row starts afresh
			if err := removeAgentIn(ctx, tx, c.ID, reg.ID); err != nil {
				return err
			}
		default:
			_, err := tx.Exec(ctx, `UPDATE wazuh_agents SET registered_device_id = ?, rev = rev + 1 WHERE connection_id = ? AND agent_id = ?`,
				deviceID, c.ID, reg.ID)
			return err
		}
		row.ConnectionID, row.RegisteredDeviceID, row.FirstSeenMS, row.LastSeenMS = c.ID, deviceID, nowMS, nowMS
		if c.Scope == ScopeOrganization {
			row.OrgID = c.OrgID
		}
		return insertAgent(ctx, tx, &row)
	})
	if err != nil {
		return err
	}
	_, err = s.Relink(ctx, c.ID)
	return err
}

// jobBusy reports whether the device's last install still waits or runs.
func (s *Service) jobBusy(ctx context.Context, connID, deviceID string, now time.Time) (bool, error) {
	var state string
	var requested int64
	err := s.o.DB.QueryRow(ctx, `SELECT state, requested_ms FROM wazuh_agent_jobs WHERE connection_id = ? AND device_id = ?`, connID, deviceID).
		Scan(&state, &requested)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return state == AgentInstalling && now.UnixMilli()-requested < (EnrolmentWait+time.Hour).Milliseconds(), nil
}

// Enrolment is the enrolment object of a device's wazuh_agent task, for
// the sealed heartbeat answer: nil when there is none (or it can't be
// opened, or it expired). job is the task's wazuh_agent object.
func (s *Service) Enrolment(ctx context.Context, deviceID string, job json.RawMessage) json.RawMessage {
	var j struct {
		Connection string `json:"connection"`
		Action     string `json:"action"`
	}
	if json.Unmarshal(job, &j) != nil || j.Action != "ensure" || j.Connection == "" {
		return nil
	}
	var agentID, name, sealed string
	var expires int64
	err := s.o.DB.QueryRow(ctx, `SELECT agent_id, agent_name, key_sealed, expires_ms FROM wazuh_enrolments WHERE connection_id = ? AND device_id = ?`,
		j.Connection, deviceID).Scan(&agentID, &name, &sealed, &expires)
	if err != nil || expires <= s.o.Now().UnixMilli() {
		return nil
	}
	key, err := s.o.Box.Open(sealKind, j.Connection+"/"+deviceID, "enrolment_key", sealed)
	if err != nil {
		return nil
	}
	raw, _ := json.Marshal(map[string]string{"agent_id": agentID, "agent_name": name, "key": key})
	return raw
}

// agentResult is what NeoDesk reads of a wazuh_agent run's result.
type agentResult struct {
	Code    string   `json:"code"`
	Output  string   `json:"output"`
	Changes []string `json:"changes"`
	Report  struct {
		AgentID string `json:"agent_id"`
		Version string `json:"version"`
		State   string `json:"state"`
	} `json:"wazuh_agent"`
}

// resultCodes are the codes a run's result may name (docs/wazuh-agent-job.md).
var resultCodes = map[string]bool{"invalid_job": true, "unsupported_action": true, "no_package": true, "package_newer_than_manager": true,
	"agent_newer_than_manager": true, "agent_not_managed": true, "enrolment_missing": true, "download_failed": true, "download_too_large": true,
	"hash_mismatch": true, "install_failed": true, "config_failed": true, "keys_failed": true, "service_failed": true, "not_connected": true,
	"not_elevated": true, "unsupported_os": true, "unsupported_type": true, "support_agent_restricted": true, "interrupted": true, "result_lost": true}

// RunAnswered takes a device's answer to its wazuh_agent run: the job's
// state, and the key goes once the answer names the agent it was for.
// status is the run's state after the answer (db.FleetRun*).
func (s *Service) RunAnswered(ctx context.Context, deviceID string, runID int64, status string, result json.RawMessage) {
	var connID, enrolledID string
	err := s.o.DB.QueryRow(ctx, `SELECT connection_id, agent_id FROM wazuh_agent_jobs WHERE run_id = ? AND device_id = ?`, runID, deviceID).
		Scan(&connID, &enrolledID)
	if err != nil {
		return
	}
	var r agentResult
	_ = json.Unmarshal(result, &r)
	if !resultCodes[r.Code] {
		r.Code = ""
	}
	if !agentIDPattern.MatchString(r.Report.AgentID) {
		r.Report.AgentID = ""
	}
	if _, ok := ParseVersion(r.Report.Version); !ok {
		r.Report.Version = ""
	}
	// The key goes once the device has it: its report names the agent
	if r.Report.AgentID != "" && r.Report.AgentID == enrolledID {
		_, _ = s.o.DB.Exec(ctx, `DELETE FROM wazuh_enrolments WHERE connection_id = ? AND device_id = ? AND agent_id = ?`, connID, deviceID, enrolledID)
	}
	// A run that started changes nothing: the answers come in no fixed
	// order, and a final one must not be undone
	if status == "running" || status == "pending" {
		return
	}
	state := AgentInstalling
	switch status {
	case "success":
		state = AgentConnected
	default:
		state = AgentFailed
		if r.Code == "agent_not_managed" {
			state = AgentUnmanaged
		}
	}
	message := cutText(r.Output, 500)
	nowMS := s.o.Now().UnixMilli()
	_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_agent_jobs SET state = ?, code = ?, message = ?, version = CASE WHEN ? <> '' THEN ? ELSE version END,
		updated_ms = ? WHERE connection_id = ? AND device_id = ? AND run_id = ?`, state, r.Code, message, r.Report.Version, r.Report.Version,
		nowMS, connID, deviceID, runID)
	if s.o.Audit != nil {
		outcome := "installed and connected"
		if state != AgentConnected {
			outcome = "failed"
			if r.Code != "" {
				outcome += " (" + r.Code + ")"
			}
		}
		label, org := connID, ""
		if c, err := loadConnection(ctx, s.o.DB, connID); err == nil {
			label, org = Label(c), s.deviceOrgOf(ctx, c, deviceID)
		}
		s.o.Audit(auditlog.WithRefs(ctx, deviceID, org), "wazuh_agent_install_finished",
			fmt.Sprintf("%s: device %s, run %d: %s", label, deviceID, runID, outcome))
	}
	// The device's report links its agent: the sync reads it now
	if s.syncAfterAnswer != nil {
		s.syncAfterAnswer(connID)
		return
	}
	// and once more when Wazuh has had the agent's first keepalive
	go func() {
		for i, wait := range []time.Duration{0, time.Minute} {
			if i > 0 {
				time.Sleep(wait)
			}
			sctx, cancel := context.WithTimeout(context.Background(), agentSyncDeadline)
			_, _ = s.SyncAgentsNow(sctx, connID)
			cancel()
		}
	}()
}

// cutText cuts text to max runes, without control characters but line
// breaks.
func cutText(text string, max int) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' || r == 0x7f {
			return -1
		}
		return r
	}, text)
	if r := []rune(text); len(r) > max {
		return string(r[:max]) + "…"
	}
	return text
}

// RunEnrolments removes keys whose time is over and marks the installs
// that waited for them as failed: the job of the same name.
func (s *Service) RunEnrolments(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		s.expireEnrolments(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Service) expireEnrolments(ctx context.Context) {
	now := s.o.Now().UnixMilli()
	_, _ = s.o.DB.Exec(ctx, `DELETE FROM wazuh_enrolments WHERE expires_ms <= ?`, now)
	_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_agent_jobs SET state = ?, code = 'not_picked_up', message = ?, updated_ms = ?
		WHERE state = ? AND requested_ms <= ?`, AgentFailed, "The device did not take the task within a day.", now, AgentInstalling,
		now-(EnrolmentWait+time.Hour).Milliseconds())
}

// jobView is the device's agent on one connection.
func (s *Service) jobView(ctx context.Context, c *Connection, deviceID string) (*AgentJobView, error) {
	views, err := s.agentStates(ctx, deviceID, map[string]*Connection{c.ID: c})
	if err != nil || len(views) == 0 {
		return nil, err
	}
	return &views[0], nil
}

// DeviceAgentStates is the device's agent on each connection that sees
// the device: the last install's state, else what Wazuh says of the
// linked agent, else missing.
func (s *Service) DeviceAgentStates(ctx context.Context, deviceID string) ([]AgentJobView, error) {
	all, err := listConnections(ctx, s.o.DB)
	if err != nil {
		return nil, err
	}
	conns := map[string]*Connection{}
	for _, c := range all {
		if !c.Enabled || s.orgMissing(ctx, c) {
			continue
		}
		if _, err := s.visibleDevice(ctx, c, deviceID); err != nil {
			continue
		}
		conns[c.ID] = c
	}
	return s.agentStates(ctx, deviceID, conns)
}

func (s *Service) agentStates(ctx context.Context, deviceID string, conns map[string]*Connection) ([]AgentJobView, error) {
	out := []AgentJobView{}
	for _, c := range sortedConnections(conns) {
		v := AgentJobView{ConnectionID: c.ID, ConnectionName: c.Name, State: AgentMissing}
		var requested, updated int64
		err := s.o.DB.QueryRow(ctx, `SELECT state, code, message, agent_id, version, task_id, run_id, requested_by, requested_ms, updated_ms
			FROM wazuh_agent_jobs WHERE connection_id = ? AND device_id = ?`, c.ID, deviceID).
			Scan(&v.State, &v.Code, &v.Message, &v.AgentID, &v.Version, &v.TaskID, &v.RunID, &v.RequestedBy, &requested, &updated)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		v.RequestedAt, v.UpdatedAt = httpx.MilliTime(requested), httpx.MilliTime(updated)
		// A linked agent says how it is now, unless an install waits or
		// failed. The device's own answer that its agent connected stands
		// until Wazuh was read after it: the sync runs every few minutes
		if v.State != AgentInstalling && v.State != AgentFailed && v.State != AgentUnmanaged {
			linked, lerr := loadAgents(ctx, s.o.DB, `connection_id = ? AND device_id = ? AND gone_ms = 0`, c.ID, deviceID)
			if lerr != nil {
				return nil, lerr
			}
			if len(linked) == 1 {
				a := linked[0]
				v.AgentID = a.AgentID
				if a.Version != "" {
					v.Version = a.Version
				}
				// Wazuh lists an agent that just connected as pending until
				// its first keepalive
				deviceNewer := v.State == AgentConnected && (updated >= a.LastSeenMS || a.Status == "pending")
				switch {
				case a.Status == "active" && a.VersionNum > 0 && a.VersionNum < s.managerVersion(ctx, c):
					v.State = AgentOutdated
				case a.Status == "active" || deviceNewer:
					v.State = AgentConnected
				default:
					v.State = AgentDisconnected
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func sortedConnections(conns map[string]*Connection) []*Connection {
	out := make([]*Connection, 0, len(conns))
	for _, c := range conns {
		out = append(out, c)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// ---- the device's report (C3) as a proof (W60)

// deviceReport is what NeoDesk reads of a device's wazuh_agent snapshot.
type deviceReport struct {
	Installed bool   `json:"installed"`
	Managed   bool   `json:"managed"`
	AgentID   string `json:"agent_id"`
}

// ReportFresh is how old a device's report may be and still count: the
// client sends one an hour, a device that sleeps keeps its last one.
const ReportFresh = 26 * time.Hour

// deviceReport reads a device's last report; ok is false when there is
// none or (with fresh > 0) it is older than fresh. The snapshot table
// holds only what came in a verified heartbeat.
func (s *Service) deviceReport(ctx context.Context, deviceID string, fresh time.Duration) (deviceReport, bool) {
	var payload, received string
	err := s.o.DB.QueryRow(ctx, `SELECT CAST(payload AS TEXT), CAST(received_at AS TEXT) FROM device_telemetry_snapshots WHERE device_id = ? AND kind = 'wazuh_agent'`,
		deviceID).Scan(&payload, &received)
	if err != nil {
		return deviceReport{}, false
	}
	return parseReport(payload, received, fresh, s.o.Now())
}

func parseReport(payload, received string, fresh time.Duration, now time.Time) (deviceReport, bool) {
	var r deviceReport
	if len(payload) > 16<<10 || json.Unmarshal([]byte(payload), &r) != nil {
		return deviceReport{}, false
	}
	if fresh > 0 {
		at, ok := snapshotTime(received)
		if !ok || now.Sub(at) > fresh {
			return deviceReport{}, false
		}
	}
	if !agentIDPattern.MatchString(r.AgentID) || !r.Installed {
		r.AgentID = ""
	}
	return r, true
}

// snapshotTime reads the snapshot table's received_at: SQLite's
// "2006-01-02 15:04:05" or a time PostgreSQL gives as text.
func snapshotTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339Nano, "2006-01-02 15:04:05.999999-07", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02T15:04:05Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// reportFits is the check of point 5: a device's report proves an agent
// of the connection only when the agent's own data fits the device:
// NeoDesk registered it for that device, or its name in Wazuh is the
// name NeoDesk gives that device's agent. A device can make its report
// name any agent id; it can't rename an agent in Wazuh.
func reportFits(a *AgentRow, deviceID string) bool {
	return a.RegisteredDeviceID == deviceID || nameFits(a.Name, deviceID)
}

// applyReports writes each agent's reported device from the devices'
// reports: the device that reports the agent and fits it, when exactly
// one does. Reports of devices the connection doesn't see never count.
func (s *Service) applyReports(ctx context.Context, c *Connection, run *syncRun, devices map[string]device) error {
	if len(devices) == 0 {
		return nil
	}
	cutoff := s.o.Now()
	rows, err := s.o.DB.Query(ctx, `SELECT device_id, CAST(payload AS TEXT), CAST(received_at AS TEXT) FROM device_telemetry_snapshots WHERE kind = 'wazuh_agent'`)
	if err != nil {
		return err
	}
	reports := map[string][]string{} // agent id -> devices that report it
	for rows.Next() {
		var id, payload, received string
		if err := rows.Scan(&id, &payload, &received); err != nil {
			rows.Close()
			return err
		}
		if _, ok := devices[id]; !ok {
			continue
		}
		if r, ok := parseReport(payload, received, ReportFresh, cutoff); ok && r.AgentID != "" {
			reports[r.AgentID] = append(reports[r.AgentID], id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	agents, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0`, c.ID)
	if err != nil {
		return err
	}
	for _, a := range agents {
		want := ""
		fitting := []string{}
		for _, id := range reports[a.AgentID] {
			if reportFits(a, id) {
				fitting = append(fitting, id)
			}
		}
		if len(fitting) == 1 {
			want = fitting[0]
		}
		if want == a.ReportedDeviceID {
			continue
		}
		err := s.o.DB.InTx(ctx, func(tx *store.Tx) error {
			if err := run.guard(ctx, tx); err != nil {
				return err
			}
			res, err := tx.Exec(ctx, `UPDATE wazuh_agents SET reported_device_id = ?, rev = rev + 1 WHERE connection_id = ? AND agent_id = ? AND row_key = ? AND rev = ?`,
				want, c.ID, a.AgentID, a.RowKey, a.Rev)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errRaced
			}
			return nil
		})
		if err != nil && !errors.Is(err, errRaced) {
			return err
		}
	}
	return nil
}
