package wazuh

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A rollout's run: the facts of every device it selects, a verdict per
// device, the stop, and the jobs it queues (rollout.go says what for).

// installedGrace is how long a device's own "installed" stands without
// Wazuh linking the agent before the device counts as missing again.
const installedGrace = time.Hour

// rolloutTrack is a device's backoff in a rollout.
type rolloutTrack struct {
	Attempts  int
	NextTryMS int64
	// SeenMS is the end of the last failed job counted
	SeenMS   int64
	LastCode string
}

// rolloutFacts is what a verdict reads of one device.
type rolloutFacts struct {
	device
	Online bool
	// NotInScope is why the device is not in scope, "" when it is
	NotInScope string
	Job        *jobRow
	// Agent is the live agent linked to the device, nil for none
	Agent *AgentRow
	// Report is the device's fresh report, nil for none; ReportMS when it
	// came
	Report   *deviceReport
	ReportMS int64
	Track    rolloutTrack
}

// verdict is a device's state in the rollout and what the run does.
type verdict struct {
	DeviceID, OrgID string
	State, Reason   string
	AgentID         string
	Version         string
	// Action is the job the device needs ("ensure"), "" for none; Wait
	// is why it waits for it ("offline", "backoff", "slots")
	Action string
	Wait   string
	Track  rolloutTrack
}

// unmanagedCodes are the ends of an install that found an agent NeoDesk
// doesn't manage: the device is left alone.
var unmanagedCodes = map[string]bool{"agent_not_managed": true, "agent_managed_elsewhere": true}

// lifecycleCodes end an install because something around it changed, not
// because it failed on the device.
var lifecycleCodes = map[string]bool{"left_scope": true, "device_deleted": true, "device_changed": true, "device_moved": true,
	"device_rekeyed": true, "connection_deleted": true, "connection_off": true, "connection_changed": true}

// backoffCounts reports whether an install that ended with code makes
// the device wait before the next one.
func backoffCounts(code string) bool { return !lifecycleCodes[code] && !unmanagedCodes[code] }

// failureCounts reports whether an install that ended with code is a
// failure for the rollout's stop: not a lifecycle end, not an agent
// someone else manages, not a device that didn't come online, not a
// person's cancel.
func failureCounts(code string) bool {
	return backoffCounts(code) && code != "not_picked_up" && code != "cancelled"
}

// judgeDevice is a device's verdict: its state from the facts, and the job it
// needs when it differs from what the rollout wants. want is the agent
// version the rollout wants (versionNum), now the run's time, since when
// the rollout runs (switched on or resumed).
func judgeDevice(f rolloutFacts, want, now, since int64) verdict {
	v := verdict{DeviceID: f.ID, OrgID: f.OrgID, Track: f.Track}
	j, a := f.Job, f.Agent
	// A failed install not counted yet starts the device's backoff; one
	// from before the rollout was resumed doesn't
	if j != nil && j.State == AgentFailed && j.UpdatedMS > v.Track.SeenMS && j.UpdatedMS >= since {
		v.Track.SeenMS, v.Track.LastCode = j.UpdatedMS, j.Code
		if backoffCounts(j.Code) {
			v.Track.Attempts++
			v.Track.NextTryMS = j.UpdatedMS + backoffAfter(v.Track.Attempts).Milliseconds()
		}
	}
	if a != nil {
		v.AgentID, v.Version = a.AgentID, strings.TrimPrefix(strings.TrimPrefix(a.Version, "Wazuh "), "v")
	}
	if f.NotInScope != "" {
		v.State, v.Reason = AgentNotInScope, f.NotInScope
		return v
	}
	if j != nil && j.open() {
		v.State = AgentInstalling
		return v
	}
	needs := func(action string) {
		switch {
		case !f.Online:
			v.Wait = "offline"
		case now < v.Track.NextTryMS:
			v.Wait = "backoff"
		default:
			v.Action = action
		}
	}
	// The agent a failed install registered is on its way out of Wazuh:
	// the device's state is the failure
	if a != nil && j != nil && j.State == AgentFailed && j.AgentID == a.AgentID && a.Status != "active" {
		a = nil
	}
	if a != nil {
		managed := a.RegisteredDeviceID == f.ID || a.ReportedDeviceID == f.ID ||
			(j != nil && j.State == AgentInstalled && j.AgentID == a.AgentID)
		if !managed {
			v.State = AgentUnmanaged
			return v
		}
		switch a.Status {
		case "active":
			v.State = AgentConnected
			if want > 0 && a.VersionNum > 0 && a.VersionNum < want {
				v.State = AgentOutdated
			}
			v.Track.Attempts, v.Track.NextTryMS = 0, 0
			return v
		case "pending", "never_connected":
			if j != nil && j.State == AgentInstalled && j.AgentID == a.AgentID && now-j.UpdatedMS < installedGrace.Milliseconds() {
				v.State = AgentInstalled
				return v
			}
		}
		v.State = AgentDisconnected
		// The device is up and its own report, newer than Wazuh's last
		// contact, says the agent isn't connected: ensure puts it right
		// with NeoDesk's registration
		if a.RegisteredDeviceID == f.ID && f.Report != nil && f.ReportMS > a.LastKeepAliveMS && (!f.Report.Installed || f.Report.State != "connected") {
			needs("ensure")
		}
		return v
	}
	if f.Report != nil && f.Report.Installed && !f.Report.Managed {
		v.State = AgentUnmanaged
		return v
	}
	switch {
	case j == nil:
		v.State = AgentMissing
	case j.State == AgentUnmanaged || unmanagedCodes[j.Code]:
		v.State = AgentUnmanaged
		return v
	case j.State == AgentInstalled && now-j.UpdatedMS < installedGrace.Milliseconds():
		v.State = AgentInstalled
		return v
	case j.State == AgentFailed && j.Code != "left_scope":
		v.State, v.Reason = AgentFailed, j.Code
	default:
		v.State = AgentMissing
	}
	needs("ensure")
	return v
}

// RolloutPlan is what a run did, or what the next one would do (a dry
// run): the jobs, the devices that differ but wait, and why.
type RolloutPlan struct {
	ConnectionID string `json:"connection_id"`
	DryRun       bool   `json:"dry_run"`
	// Stopped is the stop this run found; the run queued nothing
	Stopped *RolloutStop `json:"stopped"`
	// Error is why the run queued nothing at all (a code), "" when it ran
	Error string `json:"error"`
	// Running is how many of the connection's agent jobs wait or run;
	// Slots how many more may start
	Running int            `json:"running_count"`
	Slots   int            `json:"slots"`
	Queue   []PlannedJob   `json:"queue"`
	Waiting []PlannedJob   `json:"waiting"`
	Counts  map[string]int `json:"counts"`
	// Ended are the jobs of devices that left the scope
	Ended []string `json:"ended"`
	Wave  int64    `json:"wave_count"`
}

// PlannedJob is a device's job in a plan. Wait is why it waits:
// offline, backoff or slots; Code the refusal of a job that couldn't be
// queued.
type PlannedJob struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Action     string `json:"action"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	Wait       string `json:"wait"`
	Code       string `json:"code"`
}

// maxPlanList bounds the lists of a plan.
const maxPlanList = 200

// RolloutDryRun is what the rollout's next run would do now, without
// queueing or writing anything.
func (s *Service) RolloutDryRun(ctx context.Context, connID string) (*RolloutPlan, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	r, err := loadRollout(ctx, s.o.DB, c)
	if err != nil {
		return nil, err
	}
	return s.planRollout(ctx, c, r, true)
}

// RunRollouts runs every rollout that is due, every minute, on the
// instance that holds the lease wazuh-rollout, until ctx ends.
func (s *Service) RunRollouts(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if s.o.RolloutLease == nil || s.o.RolloutLease() {
			s.RolloutsDue(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RolloutsDue runs each running rollout whose last run is RolloutEvery or
// longer ago.
func (s *Service) RolloutsDue(ctx context.Context) {
	now := s.o.Now().UnixMilli()
	rows, err := s.o.DB.Query(ctx, `SELECT connection_id FROM wazuh_rollouts WHERE state = ? AND last_run_ms <= ? ORDER BY connection_id`,
		RolloutRunning, now-RolloutEvery.Milliseconds())
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		_, _ = s.RunRollout(ctx, id)
	}
}

// RunRollout runs a connection's rollout now, under a claim on its row:
// a second run, here or on another instance, finds it held and does
// nothing (ErrRolloutBusy).
func (s *Service) RunRollout(ctx context.Context, connID string) (*RolloutPlan, error) {
	c, err := s.usableConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	now := s.o.Now().UnixMilli()
	res, err := s.o.DB.Exec(ctx, `UPDATE wazuh_rollouts SET claim_token = ?, claim_until_ms = ? WHERE connection_id = ? AND state = ?
		AND claim_until_ms < ?`, token, now+rolloutClaim.Milliseconds(), c.ID, RolloutRunning, now)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrRolloutBusy
	}
	defer func() {
		_, _ = s.o.DB.Exec(context.WithoutCancel(ctx), `UPDATE wazuh_rollouts SET claim_token = '', claim_until_ms = 0, last_run_ms = ?
			WHERE connection_id = ? AND claim_token = ?`, s.o.Now().UnixMilli(), c.ID, token)
	}()
	if s.beforeRolloutRun != nil {
		s.beforeRolloutRun()
	}
	r, err := loadRollout(ctx, s.o.DB, c)
	if err != nil || r.State != RolloutRunning {
		return nil, err
	}
	return s.planRollout(ctx, c, r, false)
}

// planRollout judges every device the rollout selects; unless dry, it
// writes their rows, ends the jobs of devices that left the scope, checks
// the stop and queues the jobs.
func (s *Service) planRollout(ctx context.Context, c *Connection, r *Rollout, dry bool) (*RolloutPlan, error) {
	plan := &RolloutPlan{ConnectionID: c.ID, DryRun: dry, Queue: []PlannedJob{}, Waiting: []PlannedJob{}, Ended: []string{}, Counts: map[string]int{}}
	now := s.o.Now().UnixMilli()
	fail := func(code string) (*RolloutPlan, error) {
		plan.Error = code
		if !dry {
			_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_rollouts SET last_error = ? WHERE connection_id = ?`, code, c.ID)
		}
		return plan, nil
	}
	switch {
	case !c.Enabled:
		return fail("connection_off")
	case !c.Sync.Agents:
		return fail("sync_off")
	case s.fleet == nil:
		return fail("no_fleet")
	}
	if !dry {
		stop, err := s.rolloutStop(ctx, c, r)
		if err != nil {
			return nil, err
		}
		if stop != nil {
			plan.Stopped = stop
			return plan, nil
		}
	}
	cl, err := s.clientFor(c)
	if err != nil {
		return fail("wazuh_failed")
	}
	info, err := cl.Info(ctx)
	if err != nil || info.Version.IsZero() {
		return fail("wazuh_failed")
	}
	want := info.Version
	if r.Version != "" {
		pinned, ok := ParseVersion(r.Version)
		if !ok || !info.Version.AtLeast(pinned) {
			return fail("version_above_manager")
		}
		want = pinned
	}
	facts, err := s.rolloutFacts(ctx, c, r)
	if err != nil {
		return nil, err
	}
	verdicts := make([]verdict, 0, len(facts))
	for _, f := range facts {
		verdicts = append(verdicts, judgeDevice(f, versionNum(want), now, int64(r.StartedAt)))
	}
	ids := make([]string, 0, len(verdicts))
	for _, v := range verdicts {
		ids = append(ids, v.DeviceID)
	}
	names := s.deviceNames(ctx, ids)
	// Jobs the rollout queued for devices it no longer selects, or that
	// left the scope, end before anything else
	selected := map[string]verdict{}
	for _, v := range verdicts {
		selected[v.DeviceID] = v
	}
	open, err := s.openJobs(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	for _, j := range open {
		if j.Wave == 0 {
			continue
		}
		if v, ok := selected[j.DeviceID]; ok && v.State != AgentNotInScope {
			continue
		}
		plan.Ended = append(plan.Ended, j.DeviceID)
		if !dry {
			s.endJob(ctx, c.ID, j.DeviceID, j.Ref, "left_scope", "The device left the rollout's scope.")
		}
	}
	plan.Running = len(open) - len(plan.Ended)
	plan.Slots = max(RolloutParallel-plan.Running, 0)
	// Who gets a slot: the devices with fewest failures first, then by id
	order := make([]int, 0, len(verdicts))
	for i, v := range verdicts {
		if v.Action != "" {
			order = append(order, i)
		}
	}
	sort.SliceStable(order, func(a, b int) bool {
		va, vb := verdicts[order[a]], verdicts[order[b]]
		if va.Track.Attempts != vb.Track.Attempts {
			return va.Track.Attempts < vb.Track.Attempts
		}
		return va.DeviceID < vb.DeviceID
	})
	queued := 0
	for _, i := range order {
		if queued >= plan.Slots {
			verdicts[i].Wait, verdicts[i].Action = "slots", ""
			continue
		}
		queued++
	}
	if !dry && queued > 0 {
		r.wave++
		if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_rollouts SET wave = ? WHERE connection_id = ?`, r.wave, c.ID); err != nil {
			return nil, err
		}
	}
	plan.Wave = r.wave
	groups := s.rolloutGroups(ctx, cl, r, dry)
	for _, i := range order {
		v := &verdicts[i]
		if v.Action == "" {
			continue
		}
		job := PlannedJob{DeviceID: v.DeviceID, DeviceName: names[v.DeviceID], Action: v.Action, State: v.State, Reason: v.Reason}
		if !dry {
			code := s.queueRolloutJob(ctx, c, r, v, &info, want, groups)
			if code != "" {
				job.Code = code
				v.Track.Attempts++
				v.Track.NextTryMS = now + backoffAfter(v.Track.Attempts).Milliseconds()
				v.Track.LastCode = code
				if unmanagedCodes[code] {
					v.State = AgentUnmanaged
				} else {
					v.State, v.Reason = AgentFailed, code
				}
			} else {
				v.State, v.Reason = AgentInstalling, ""
			}
		}
		if len(plan.Queue) < maxPlanList {
			plan.Queue = append(plan.Queue, job)
		}
	}
	for _, v := range verdicts {
		if v.Wait != "" && len(plan.Waiting) < maxPlanList {
			plan.Waiting = append(plan.Waiting, PlannedJob{DeviceID: v.DeviceID, DeviceName: names[v.DeviceID], Action: "ensure", State: v.State,
				Reason: v.Reason, Wait: v.Wait})
		}
		plan.Counts[v.State]++
	}
	if !dry {
		if err := s.saveVerdicts(ctx, c, verdicts); err != nil {
			return nil, err
		}
		_, _ = s.o.DB.Exec(ctx, `UPDATE wazuh_rollouts SET last_error = '' WHERE connection_id = ?`, c.ID)
	}
	return plan, nil
}

// queueRolloutJob queues a device's job through the install, as the
// rollout's account; "" when it is queued, else the refusal's code.
func (s *Service) queueRolloutJob(ctx context.Context, c *Connection, r *Rollout, v *verdict, info *Info, want Version, groups func(orgID string) []string) string {
	req := InstallRequest{ConnectionID: c.ID, DeviceID: v.DeviceID, Account: r.RunAs, ManagerAddress: r.ManagerAddress,
		ManagerPort: r.ManagerPort, PublicURL: s.publicURL(), Wave: r.wave, Groups: groups(v.OrgID), info: info}
	if r.Version != "" {
		req.Version = want
	}
	_, err := s.InstallAgent(ctx, req)
	if err == nil {
		return ""
	}
	var restricted *DeviceRestrictedError
	switch {
	case errors.Is(err, ErrAgentNotManaged):
		return "agent_not_managed"
	case errors.Is(err, ErrClientTooOld):
		return "client_cant_install"
	case errors.Is(err, ErrAgentOSUnsupported), errors.Is(err, ErrNoAgentPackage):
		return "no_package"
	case errors.Is(err, ErrAgentJobBusy):
		return "busy"
	case errors.Is(err, ErrManagerAddress):
		return "invalid_manager_address"
	case errors.Is(err, ErrAgentNameTaken):
		return "agent_name_taken"
	case errors.As(err, &restricted):
		return "fleet_restricted"
	}
	// The install's own failure is on its job row
	if j, _ := loadJob(ctx, s.o.DB, c.ID, v.DeviceID); j != nil && j.State == AgentFailed && j.Code != "" {
		return j.Code
	}
	return "wazuh_failed"
}

// publicURL is the console's address for the label neodesk.url, when
// the server knows it (SetPublicURL).
func (s *Service) publicURL() string {
	if s.public != nil {
		return s.public()
	}
	return ""
}

// SetPublicURL names where the console's address comes from: the
// rollout's jobs label their agents with it.
func (s *Service) SetPublicURL(f func() string) { s.public = f }

// rolloutGroups gives the Wazuh groups of a device's new registration:
// the rollout's groups and, with OrgGroups, neodesk-<organization id>,
// made in Wazuh once a run when missing. A group Wazuh can't make is left
// out, so the install still runs.
func (s *Service) rolloutGroups(ctx context.Context, cl Client, r *Rollout, dry bool) func(orgID string) []string {
	made := map[string]bool{}
	return func(orgID string) []string {
		out := append([]string{}, r.Groups...)
		if !r.OrgGroups || orgID == "" {
			return out
		}
		name := OrgGroupName(orgID)
		if dry {
			return append(out, name)
		}
		ok, seen := made[name]
		if !seen {
			ok = cl.CreateAgentGroup(ctx, name) == nil
			made[name] = ok
		}
		if ok {
			out = append(out, name)
		}
		return out
	}
}

// OrgGroupName is the Wazuh group of an organization's agents:
// neodesk-<organization id>, with what Wazuh doesn't take in a group's
// name replaced.
func OrgGroupName(orgID string) string {
	name := "neodesk-" + strings.Trim(agentNameUnsafe.ReplaceAllString(orgID, "-"), "-.")
	if len(name) > 128 {
		name = name[:128]
	}
	return name
}

// openJobs are the connection's agent jobs that wait or run.
func (s *Service) openJobs(ctx context.Context, connID string) ([]*jobRow, error) {
	rows, err := s.o.DB.Query(ctx, `SELECT `+jobColumns+` FROM wazuh_agent_jobs WHERE connection_id = ? AND state IN `+openJobStates+`
		ORDER BY device_id`, connID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*jobRow
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// rolloutFacts reads what judgeDevice needs of every device the rollout
// selects: within the connection's scope always (W60), then the
// rollout's organization or device group.
func (s *Service) rolloutFacts(ctx context.Context, c *Connection, r *Rollout) ([]rolloutFacts, error) {
	cond, args := scopeCondition(c)
	switch r.Scope {
	case RolloutScopeOrganization:
		cond += ` AND ` + deviceOrg + ` = ?`
		args = append(args, r.ScopeOrgID)
	case RolloutScopeGroup:
		cond += ` AND EXISTS (SELECT 1 FROM device_group_members m WHERE m.peer_id = p.id AND m.device_group_id = ?)`
		args = append(args, r.ScopeGroupID)
	}
	rows, err := s.o.DB.Query(ctx, `SELECT p.id, COALESCE(p.hostname, ''), COALESCE(p.ip, ''), `+deviceOrg+`, `+deviceKey+`,
		COALESCE(p.os, ''), COALESCE(p.status, '') FROM peers p WHERE `+peersAlive(s.o.DB)+cond+` ORDER BY p.id`, args...)
	if err != nil {
		return nil, err
	}
	var facts []rolloutFacts
	devices := map[string]device{}
	for rows.Next() {
		var f rolloutFacts
		var addr, osText, status string
		if err := rows.Scan(&f.ID, &f.Host, &addr, &f.OrgID, &f.Key, &osText, &status); err != nil {
			rows.Close()
			return nil, err
		}
		f.Addr = normalAddr(addr)
		if c.Scope == ScopeOrganization {
			f.OrgID = c.OrgID
		}
		f.Online = strings.EqualFold(status, "online")
		switch {
		case osFamily(osText) == "":
			f.NotInScope = ReasonNoPackage
		case !s.fleet.Capable(f.ID) || signingFingerprint(s.fleet.DeviceKey(f.ID)) == "":
			f.NotInScope = ReasonClientCantInstall
		case s.fleet.Restriction(f.ID) != "":
			f.NotInScope = ReasonFleetRestricted
		}
		facts = append(facts, f)
		devices[f.ID] = f.device
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	jobs := map[string]*jobRow{}
	jrows, err := s.o.DB.Query(ctx, `SELECT `+jobColumns+` FROM wazuh_agent_jobs WHERE connection_id = ?`, c.ID)
	if err != nil {
		return nil, err
	}
	for jrows.Next() {
		j, err := scanJob(jrows)
		if err != nil {
			jrows.Close()
			return nil, err
		}
		jobs[j.DeviceID] = j
	}
	jrows.Close()
	linked, err := loadAgents(ctx, s.o.DB, `connection_id = ? AND gone_ms = 0 AND device_id <> ''`, c.ID)
	if err != nil {
		return nil, err
	}
	agents := map[string]*AgentRow{}
	for _, a := range linked {
		if linkFits(c, devices, a) {
			agents[a.DeviceID] = a
		}
	}
	tracks := map[string]rolloutTrack{}
	trows, err := s.o.DB.Query(ctx, `SELECT device_id, attempts, next_try_ms, seen_ms, last_code FROM wazuh_rollout_devices WHERE connection_id = ?`, c.ID)
	if err != nil {
		return nil, err
	}
	for trows.Next() {
		var id string
		var t rolloutTrack
		if err := trows.Scan(&id, &t.Attempts, &t.NextTryMS, &t.SeenMS, &t.LastCode); err != nil {
			trows.Close()
			return nil, err
		}
		tracks[id] = t
	}
	trows.Close()
	reports, err := s.reportsWithTime(ctx, devices)
	if err != nil {
		return nil, err
	}
	for i := range facts {
		f := &facts[i]
		f.Job, f.Agent, f.Track = jobs[f.ID], agents[f.ID], tracks[f.ID]
		if rep, ok := reports[f.ID]; ok {
			f.Report, f.ReportMS = &rep.r, rep.at
		}
	}
	return facts, nil
}

type timedReport struct {
	r  deviceReport
	at int64
}

// reportsWithTime are the fresh reports of the devices with when each
// came.
func (s *Service) reportsWithTime(ctx context.Context, devices map[string]device) (map[string]timedReport, error) {
	out := map[string]timedReport{}
	if len(devices) == 0 {
		return out, nil
	}
	rows, err := s.o.DB.Query(ctx, `SELECT device_id, CAST(payload AS TEXT), CAST(received_at AS TEXT) FROM device_telemetry_snapshots WHERE kind = 'wazuh_agent'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.o.Now()
	for rows.Next() {
		var id, payload, received string
		if err := rows.Scan(&id, &payload, &received); err != nil {
			return nil, err
		}
		if _, ok := devices[id]; !ok {
			continue
		}
		if r, ok := parseReport(payload, received, ReportFresh, now); ok {
			at, _ := snapshotTime(received)
			out[id] = timedReport{r: r, at: at.UnixMilli()}
		}
	}
	return out, rows.Err()
}

// saveVerdicts writes the run's verdicts as the rollout's devices; the
// rows of devices it no longer selects go.
func (s *Service) saveVerdicts(ctx context.Context, c *Connection, verdicts []verdict) error {
	now := s.o.Now().UnixMilli()
	return s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM wazuh_rollout_devices WHERE connection_id = ?`, c.ID); err != nil {
			return err
		}
		for _, v := range verdicts {
			if _, err := tx.Exec(ctx, `INSERT INTO wazuh_rollout_devices (connection_id, device_id, org_id, state, reason, agent_id, version,
				attempts, next_try_ms, seen_ms, last_code, updated_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				c.ID, v.DeviceID, nullable(v.OrgID), v.State, v.Reason, v.AgentID, v.Version, v.Track.Attempts, v.Track.NextTryMS,
				v.Track.SeenMS, v.Track.LastCode, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// rolloutStop judges the jobs the rollout queued since it started or was
// resumed: when more than a tenth of the last rolloutWindow that finished
// failed, and enough finished, it stops the rollout and answers why;
// nil while it may go on.
func (s *Service) rolloutStop(ctx context.Context, c *Connection, r *Rollout) (*RolloutStop, error) {
	var queued int
	if err := s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM wazuh_agent_jobs WHERE connection_id = ? AND wave > 0 AND requested_ms >= ?`,
		c.ID, int64(r.StartedAt)).Scan(&queued); err != nil {
		return nil, err
	}
	rows, err := s.o.DB.Query(ctx, `SELECT state, code FROM wazuh_agent_jobs WHERE connection_id = ? AND wave > 0 AND requested_ms >= ?
		AND state IN (?, ?, ?) ORDER BY updated_ms DESC`, c.ID, int64(r.StartedAt), AgentInstalled, AgentFailed, AgentUnmanaged)
	if err != nil {
		return nil, err
	}
	stop := RolloutStop{}
	codes := map[string]int{}
	for rows.Next() && stop.Finished < rolloutWindow {
		var state, code string
		if err := rows.Scan(&state, &code); err != nil {
			rows.Close()
			return nil, err
		}
		if state != AgentInstalled && !failureCounts(code) {
			continue
		}
		stop.Finished++
		if state == AgentFailed {
			stop.Failed++
			codes[code]++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	need := min(rolloutMinFinished, queued)
	if stop.Finished == 0 || stop.Finished < need || stop.Failed*10 <= stop.Finished {
		return nil, nil
	}
	for code, n := range codes {
		if n > stop.CodeCount || (n == stop.CodeCount && code < stop.Code) {
			stop.Code, stop.CodeCount = code, n
		}
	}
	now := s.o.Now().UnixMilli()
	stop.At = httpx.MilliTime(now)
	res, err := s.o.DB.Exec(ctx, `UPDATE wazuh_rollouts SET state = ?, stop_ms = ?, stop_failed = ?, stop_finished = ?, stop_code = ?,
		stop_code_count = ?, updated_ms = ? WHERE connection_id = ? AND state = ?`, RolloutStopped, now, stop.Failed, stop.Finished, stop.Code,
		stop.CodeCount, now, c.ID, RolloutRunning)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &stop, nil
	}
	details := fmt.Sprintf("%s: stopped, %d of the last %d installs failed, most with %s (%d)", Label(c), stop.Failed, stop.Finished,
		stop.Code, stop.CodeCount)
	if s.o.Audit != nil {
		s.o.Audit(ctx, "wazuh_rollout_stopped", details)
	}
	if s.rolloutNotice != nil {
		_ = s.rolloutNotice(context.WithoutCancel(ctx), RolloutNotice{ConnectionID: c.ID, ConnectionName: c.Name, OrgID: c.OrgID, Stop: stop})
	}
	return &stop, nil
}

// RolloutNotice is a stopped rollout, for the NeoDesk alert it raises.
type RolloutNotice struct {
	ConnectionID   string
	ConnectionName string
	OrgID          string
	Stop           RolloutStop
}

// SetRolloutNotice names what raises the NeoDesk alert of a stopped
// rollout.
func (s *Service) SetRolloutNotice(f func(ctx context.Context, n RolloutNotice) error) { s.rolloutNotice = f }
