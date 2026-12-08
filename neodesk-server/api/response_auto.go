package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// Automatic responses are the response actions a rule or a workflow
// takes by itself. Every one goes through RunAutoResponse, which holds:
//
//   - the account it runs as must hold the action's permission at that
//     moment (device.respond, device.isolate for isolate and release);
//   - a device that can't take the action is skipped, not failed;
//   - automatic isolation is fenced (PLAN D2): off until an
//     administrator switches it on, capped per hour for the installation
//     and per rule or workflow, never for a protected host (no override),
//     always with an end (4 hours unless said, at most 24);
//   - a dry run records what would have happened and sends nothing;
//   - each outcome is logged (device_response_auto) and audited with the
//     alert, the rule or workflow and the account.

// ResponseFence is the fence of automatic isolation as the console keeps
// it.
type ResponseFence struct {
	// AutoIsolate lets rules and workflows isolate devices at all
	AutoIsolate bool
	// PerHour caps the automatic isolations of the installation in an
	// hour, PerSourceHour those of one rule or workflow
	PerHour       int
	PerSourceHour int
}

// The fence's defaults and bounds.
const (
	FencePerHourDefault       = 10
	FencePerSourceHourDefault = 5
	FencePerHourMax           = 1000
	// An automatic isolation ends after AutoIsolateHoursDefault unless the
	// rule or step says otherwise, after AutoIsolateHoursMax at the most
	AutoIsolateHoursDefault = 4
	AutoIsolateHoursMax     = 24
)

// Normalized gives a fence its defaults and bounds.
func (f ResponseFence) Normalized() ResponseFence {
	if f.PerHour < 1 {
		f.PerHour = FencePerHourDefault
	}
	if f.PerHour > FencePerHourMax {
		f.PerHour = FencePerHourMax
	}
	if f.PerSourceHour < 1 {
		f.PerSourceHour = FencePerSourceHourDefault
	}
	if f.PerSourceHour > f.PerHour {
		f.PerSourceHour = f.PerHour
	}
	return f
}

// AutoResponse is an action a rule or a workflow takes by itself.
type AutoResponse struct {
	DeviceID string
	Kind     string
	// Account is who the rule or workflow runs as: the account that saved
	// it last
	Account string
	// Source is "rule:<id>" or "workflow:<id>", SourceName its name
	Source     string
	SourceName string
	// Alert names the alert that started it, "" for none
	Alert  string
	DryRun bool
	// UntilHours ends an isolation: 0 for the default, at most 24
	UntilHours int
	// Title and Text of a message
	Title string
	Text  string
}

// AutoResult is what became of an automatic response: Outcome is one of
// db.ResponseAuto*, Reason says why for anything but issued.
type AutoResult struct {
	Outcome  string
	Reason   string
	ActionID string
}

// The kinds a rule or workflow may take by itself.
var autoResponseKinds = map[string]bool{
	db.ResponseEndSessions: true, db.ResponseBlockSessions: true, db.ResponseLockScreen: true,
	db.ResponseMessage: true, db.ResponseIsolate: true, db.ResponseRelease: true,
}

// AutoResponsePermission is the permission an automatic action needs.
func AutoResponsePermission(kind string) string {
	if kind == db.ResponseIsolate || kind == db.ResponseRelease {
		return auth.PermDeviceIsolate
	}
	return auth.PermDeviceRespond
}

// ResponseCapAlert is a cap of automatic isolation that was hit: the
// console raises an alert about it.
type ResponseCapAlert struct {
	Source     string
	SourceName string
	DeviceID   string
	// Scope is "installation" or "source"
	Scope string
	Limit int
	Alert string
}

type autoRuntime struct {
	fence    atomic.Pointer[func() ResponseFence]
	capAlert atomic.Pointer[func(ResponseCapAlert)]
	// mu makes counting and isolating one step in this process
	mu sync.Mutex
}

// SetResponseFence names who answers the fence (the console's setting);
// nil for nobody, which keeps automatic isolation off.
func (s *Server) SetResponseFence(fn func() ResponseFence) {
	if fn == nil {
		s.auto.fence.Store(nil)
		return
	}
	s.auto.fence.Store(&fn)
}

// SetResponseCapAlert names who raises the alert of a cap that was hit.
func (s *Server) SetResponseCapAlert(fn func(ResponseCapAlert)) {
	if fn == nil {
		s.auto.capAlert.Store(nil)
		return
	}
	s.auto.capAlert.Store(&fn)
}

// ResponseFenceNow is the fence in force.
func (s *Server) ResponseFenceNow() ResponseFence {
	if fn := s.auto.fence.Load(); fn != nil {
		return (*fn)().Normalized()
	}
	return ResponseFence{}.Normalized()
}

// RunAutoResponse takes an automatic action on a device, or says why not.
func (s *Server) RunAutoResponse(a AutoResponse) AutoResult {
	entry := &db.ResponseAutoEntry{DeviceID: a.DeviceID, Kind: a.Kind, Source: a.Source, SourceName: a.SourceName,
		Account: a.Account, Alert: a.Alert}
	entry.OrgID, _ = s.db.GetDeviceOrgID(a.DeviceID)
	finish := func(outcome, reason string) AutoResult {
		entry.Outcome, entry.Reason = outcome, reason
		s.logAutoResponse(entry)
		return AutoResult{Outcome: outcome, Reason: reason, ActionID: entry.ActionID}
	}
	if !autoResponseKinds[a.Kind] {
		return finish(db.ResponseAutoRefused, "not an action a rule or workflow takes")
	}
	if a.Account == "" {
		return finish(db.ResponseAutoRefused, "no account to run as")
	}
	perm := AutoResponsePermission(a.Kind)
	may, err := s.fleetAccountHolds(nil, a.Account, perm)
	if err != nil {
		return finish(db.ResponseAutoRefused, "permission unknown: "+err.Error())
	}
	if !may {
		return finish(db.ResponseAutoRefused, fmt.Sprintf("%s may not take this action (%s)", a.Account, perm))
	}
	peer, err := s.db.GetPeer(a.DeviceID)
	if err != nil || peer == nil {
		return finish(db.ResponseAutoSkipped, "no such device")
	}
	if capability := ResponseCapabilityOf(a.Kind); capability != "" && !s.DeviceCapable(a.DeviceID, capability) {
		return finish(db.ResponseAutoSkipped, "capability missing: "+capability)
	}
	req := ResponseRequest{DeviceID: a.DeviceID, Kind: a.Kind, By: a.Account, Title: a.Title, Text: a.Text}
	if a.Kind == db.ResponseIsolate {
		hours := a.UntilHours
		if hours <= 0 {
			hours = AutoIsolateHoursDefault
		}
		if hours > AutoIsolateHoursMax {
			hours = AutoIsolateHoursMax
		}
		req.Until = time.Now().Add(time.Duration(hours) * time.Hour)
		entry.Until = req.Until.UTC().Format(time.RFC3339)
		fence := s.ResponseFenceNow()
		if !fence.AutoIsolate {
			return finish(db.ResponseAutoRefused, "automatic isolation is switched off on this server")
		}
		// No override for an automatic run
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		reasons := s.protectedReasons(ctx, peer)
		cancel()
		if len(reasons) > 0 {
			return finish(db.ResponseAutoRefused, "protected host: "+strings.Join(reasons, ", "))
		}
		if a.DryRun {
			return finish(db.ResponseAutoDryRun, "")
		}
		s.auto.mu.Lock()
		defer s.auto.mu.Unlock()
		since := time.Now().Add(-time.Hour)
		all, err := s.db.Response().CountResponseAuto(db.ResponseIsolate, db.ResponseAutoIssued, "", since)
		if err != nil {
			return finish(db.ResponseAutoRefused, "the cap can't be counted: "+err.Error())
		}
		own, err := s.db.Response().CountResponseAuto(db.ResponseIsolate, db.ResponseAutoIssued, a.Source, since)
		if err != nil {
			return finish(db.ResponseAutoRefused, "the cap can't be counted: "+err.Error())
		}
		switch {
		case all >= fence.PerHour:
			return s.capped(a, entry, "installation", fence.PerHour)
		case own >= fence.PerSourceHour:
			return s.capped(a, entry, "source", fence.PerSourceHour)
		}
	} else if a.DryRun {
		return finish(db.ResponseAutoDryRun, "")
	}
	action, err := s.IssueResponse(req)
	if err != nil {
		var capErr *ResponseCapabilityError
		var invalid *ResponseInvalidError
		switch {
		case errors.As(err, &capErr):
			return finish(db.ResponseAutoSkipped, "capability missing: "+capErr.Capability)
		case errors.Is(err, ErrResponseNoChange):
			return finish(db.ResponseAutoSkipped, "the device is already in that state")
		case errors.As(err, &invalid):
			return finish(db.ResponseAutoRefused, "invalid "+invalid.Field+": "+invalid.Reason)
		case errors.Is(err, ErrResponseTooMany):
			return finish(db.ResponseAutoRefused, "too many open actions on the device")
		case errors.Is(err, ErrResponseServerAddress):
			return finish(db.ResponseAutoRefused, "the server's public address is not known")
		}
		return finish(db.ResponseAutoRefused, err.Error())
	}
	entry.ActionID = action.ActionID
	res := finish(db.ResponseAutoIssued, "")
	s.publishResponse("requested", a.DeviceID, a.Kind, action.ActionID, action.Status, action.Code)
	return res
}

// capped refuses an isolation over a cap, and has an alert raised for the
// first one of the hour per rule or workflow.
func (s *Server) capped(a AutoResponse, entry *db.ResponseAutoEntry, scope string, limit int) AutoResult {
	before, _ := s.db.Response().CountResponseAuto(db.ResponseIsolate, db.ResponseAutoCapped, a.Source, time.Now().Add(-time.Hour))
	entry.Outcome = db.ResponseAutoCapped
	if scope == "installation" {
		entry.Reason = fmt.Sprintf("the installation isolated %d devices by rule or workflow within the hour, its cap", limit)
	} else {
		entry.Reason = fmt.Sprintf("%s isolated %d devices within the hour, its cap", a.SourceName, limit)
	}
	s.logAutoResponse(entry)
	if before == 0 {
		if fn := s.auto.capAlert.Load(); fn != nil {
			(*fn)(ResponseCapAlert{Source: a.Source, SourceName: a.SourceName, DeviceID: a.DeviceID, Scope: scope, Limit: limit, Alert: a.Alert})
		}
	}
	return AutoResult{Outcome: db.ResponseAutoCapped, Reason: entry.Reason}
}

// logAutoResponse writes the log line and the audit entry of an outcome.
func (s *Server) logAutoResponse(e *db.ResponseAutoEntry) {
	if err := s.db.Response().AddResponseAuto(e); err != nil {
		log.Printf("[response] the log of automatic responses: %v", err)
	}
	fields := []string{"action=" + e.Kind, "status=" + e.Outcome, "automatic=" + e.Source, "as=" + e.Account}
	if e.SourceName != "" {
		fields = append(fields, "by="+strconv.Quote(e.SourceName))
	}
	if e.Alert != "" {
		fields = append(fields, "alert="+strconv.Quote(e.Alert))
	}
	if e.ActionID != "" {
		fields = append(fields, "action_id="+e.ActionID)
	}
	if e.Until != "" {
		fields = append(fields, "until="+e.Until)
	}
	if e.Reason != "" {
		fields = append(fields, "reason="+strconv.Quote(e.Reason))
	}
	what := map[string]string{
		db.ResponseAutoIssued: "requested", db.ResponseAutoRefused: "refused", db.ResponseAutoSkipped: "skipped",
		db.ResponseAutoDryRun: "recorded as a dry run", db.ResponseAutoCapped: "stopped by its cap",
	}[e.Outcome]
	text := "Automatic response action " + e.Kind + " on " + e.DeviceID + " " + what
	switch e.Outcome {
	case db.ResponseAutoDryRun:
		s.responseAudit(ResponseAuditEvent{Actor: e.Account, DeviceID: e.DeviceID, Action: "device_response_dry_run",
			Details: auditLine(text, fields...)})
	case db.ResponseAutoCapped:
		s.responseAudit(ResponseAuditEvent{Actor: e.Account, DeviceID: e.DeviceID, Action: "device_response_capped",
			Details: auditLine(text, fields...)})
	default:
		s.responseAudit(ResponseAuditEvent{Actor: e.Account, DeviceID: e.DeviceID, Action: "device_response_requested",
			Details: auditLine(text, fields...)})
	}
}
