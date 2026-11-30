package maintenance

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/alerts"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// Logger takes the lines the service logs.
type Logger interface {
	Info(args ...any)
	Error(args ...any)
}

// Options are the settings of a Service.
type Options struct {
	// DB is the console's database.
	DB *store.DB
	// Resolve names the devices of a scope that is not "all".
	Resolve func(ctx context.Context, scope string) ([]string, error)
	// Zone is the server's time zone (Settings, Time). Nil means UTC.
	Zone func(ctx context.Context) *time.Location
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Audit writes an audit entry of the server itself (no account).
	Audit func(ctx context.Context, action, details string)
	// Logger takes what the service logs; nil logs nothing.
	Logger Logger
	// Lease reports whether this instance runs the sweep of Run; nil
	// always does.
	Lease func() bool
	// Summary sends the summary of a rule's quiet hours (mail and
	// channels); nil sends none.
	Summary func(ctx context.Context, s *Summary)
	// RefreshEvery is how long the devices of the windows are kept before
	// they are read again. Zero means 30 seconds.
	RefreshEvery time.Duration
}

// Service holds alerts back for the devices of running maintenance
// windows (Decide) and announces the start and end of each run (Sweep).
// It is safe for concurrent use.
type Service struct {
	o Options

	mu       sync.Mutex
	loadedAt time.Time
	active   []*activeWindow

	sweeping sync.Mutex
}

// activeWindow is a window that runs, is in its grace time or starts
// soon, with its devices.
type activeWindow struct {
	w       *Window
	zone    *time.Location
	all     bool
	devices map[string]bool
}

// New returns a service. It starts nothing.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.RefreshEvery <= 0 {
		o.RefreshEvery = 30 * time.Second
	}
	return &Service{o: o}
}

func (s *Service) logError(args ...any) {
	if s.o.Logger != nil {
		s.o.Logger.Error(args...)
	}
}

func (s *Service) audit(ctx context.Context, action, details string) {
	if s.o.Audit != nil {
		s.o.Audit(ctx, action, details)
	}
}

// ServerZone is the server's time zone.
func (s *Service) ServerZone(ctx context.Context) *time.Location {
	if s.o.Zone != nil {
		if z := s.o.Zone(ctx); z != nil {
			return z
		}
	}
	return time.UTC
}

// ZoneOf is the zone a window's times are read in: its own, else the
// server's.
func (s *Service) ZoneOf(ctx context.Context, w *Window) *time.Location {
	if w.TimeZone != "" {
		if z, err := time.LoadLocation(w.TimeZone); err == nil {
			return z
		}
	}
	return s.ServerZone(ctx)
}

// Devices are the devices of a window's scope now; all is true for a
// window of the whole server.
func (s *Service) Devices(ctx context.Context, w *Window) (all bool, devices []string, err error) {
	if w.WholeServer() {
		return true, nil, nil
	}
	if s.o.Resolve == nil {
		return false, nil, fmt.Errorf("no device resolver")
	}
	devices, err = s.o.Resolve(ctx, w.Scope)
	return false, devices, err
}

// Invalidate drops what the service knows of the windows; the next
// decision reads them again. The routes call it after every change.
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.loadedAt = time.Time{}
	s.mu.Unlock()
}

// HoldRun is the run of a window that holds a device at t: t is in the
// run or in the grace time after it. ok is false when there is none.
func HoldRun(w *Window, zone *time.Location, t time.Time) (Run, bool) {
	grace := w.Grace()
	for _, r := range w.ScheduleIn(zone).Runs(t.Add(-grace), t.Add(time.Minute)) {
		r, ok := w.cut(r)
		if !ok {
			continue
		}
		if !t.Before(r.Start) && t.Before(r.End.Add(grace)) {
			return r, true
		}
	}
	return Run{}, false
}

// RunningAt is the run of a window at t, without the grace time.
func RunningAt(w *Window, zone *time.Location, t time.Time) (Run, bool) {
	for _, r := range w.ScheduleIn(zone).Runs(t, t.Add(time.Minute)) {
		r, ok := w.cut(r)
		if ok && r.Contains(t) {
			return r, true
		}
	}
	return Run{}, false
}

// NextRun is the run of a window that runs at t or comes next, with its
// end or extension applied.
func NextRun(w *Window, zone *time.Location, t time.Time) (Run, bool) {
	for _, r := range w.ScheduleIn(zone).Runs(t, t.AddDate(0, 0, 400)) {
		if r, ok := w.cut(r); ok && r.End.After(t) {
			return r, true
		}
	}
	return Run{}, false
}

// refresh reads the windows again when what it knows is older than
// RefreshEvery: the ones that hold devices now or start within two
// minutes, each with its devices.
func (s *Service) refresh(ctx context.Context, now time.Time) []*activeWindow {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loadedAt.IsZero() && now.Sub(s.loadedAt) < s.o.RefreshEvery && now.After(s.loadedAt) {
		return s.active
	}
	windows, err := ListWindows(ctx, s.o.DB)
	if err != nil {
		s.logError("Maintenance windows not read:", err)
		return s.active
	}
	var active []*activeWindow
	for _, w := range windows {
		zone := s.ZoneOf(ctx, w)
		soon := now.Add(2*time.Minute + s.o.RefreshEvery)
		_, holds := HoldRun(w, zone, now)
		if !holds {
			if r, ok := NextRun(w, zone, now); !ok || r.Start.After(soon) {
				continue
			}
		}
		all, devices, err := s.Devices(ctx, w)
		if err != nil {
			s.logError("Devices of maintenance window "+w.Name+" not read:", err)
			continue
		}
		set := make(map[string]bool, len(devices))
		for _, d := range devices {
			set[d] = true
		}
		active = append(active, &activeWindow{w: w, zone: zone, all: all, devices: set})
	}
	s.active, s.loadedAt = active, now
	return active
}

// HoldFor is the window that holds the alerts of a device at t, nil for
// none. Of several, the one created first holds.
func (s *Service) HoldFor(ctx context.Context, deviceID string, t time.Time) *Window {
	if deviceID == "" {
		return nil
	}
	var holder *Window
	for _, a := range s.refresh(ctx, t) {
		if !a.all && !a.devices[deviceID] {
			continue
		}
		if _, ok := HoldRun(a.w, a.zone, t); ok && (holder == nil || a.w.CreatedMS < holder.CreatedMS) {
			holder = a.w
		}
	}
	return holder
}

// Decide is the alerts.Gate: a paused rule, or one muted for the device,
// writes nothing; an alert for a device that a window holds is written as
// held by it; one in its rule's quiet hours is written to go out in the
// summary.
func (s *Service) Decide(ctx context.Context, due alerts.Due) alerts.Decision {
	at := due.At
	if at.IsZero() {
		at = s.o.Now()
	}
	if s.snoozed(ctx, due.RuleID, due.DeviceID, at) {
		return alerts.Decision{Drop: true}
	}
	if w := s.HoldFor(ctx, due.DeviceID, at); w != nil {
		return alerts.Decision{Hold: &alerts.Hold{WindowID: w.ID, WindowName: w.Name}}
	}
	if rule, err := strconv.ParseInt(due.RuleID, 10, 64); err == nil && s.quietFor(ctx, rule, due.Severity, at) {
		return alerts.Decision{Quiet: true}
	}
	return alerts.Decision{}
}

// Run is the console's "maintenance" job: a Sweep every interval until
// ctx ends, on the instance that holds the lease.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.o.Lease != nil && !s.o.Lease() {
				continue
			}
			s.Sweep(ctx)
		}
	}
}

// Sweep turns paused rules back on whose time came, and announces the runs
// that started and ended since the last sweep: an audit entry each. Every announcement is claimed in the database
// first, so two instances that sweep at once announce it once.
func (s *Service) Sweep(ctx context.Context) {
	if !s.sweeping.TryLock() {
		return
	}
	defer s.sweeping.Unlock()
	now := s.o.Now()
	s.resumeSnoozes(ctx, now)
	s.sendSummaries(ctx, now)
	windows, err := ListWindows(ctx, s.o.DB)
	if err != nil {
		s.logError("Maintenance windows not read:", err)
		return
	}
	for _, w := range windows {
		zone := s.ZoneOf(ctx, w)
		for _, r := range w.ScheduleIn(zone).Runs(now.Add(-2*24*time.Hour), now.Add(time.Second)) {
			r, ok := w.cut(r)
			if !ok || r.Start.After(now) {
				continue
			}
			s.announce(ctx, w, r, now)
		}
	}
}

// announce writes the start of a run once, and its end once it is over.
// A run that ended before it was ever seen (the console was down) is
// recorded without a start entry.
func (s *Service) announce(ctx context.Context, w *Window, r Run, now time.Time) {
	db := s.o.DB
	startMS, endMS := r.Start.UnixMilli(), r.End.UnixMilli()
	res, err := db.Exec(ctx, `INSERT INTO maintenance_occurrences (window_id, start_ms, end_ms, started_ms)
		VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, w.ID, startMS, endMS, now.UnixMilli())
	if err != nil {
		s.logError("Maintenance window run not recorded:", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 1 && r.End.After(now) {
		s.audit(ctx, "maintenance_window_started", "Window "+w.ID+": "+w.Name+", until "+r.End.UTC().Format(time.RFC3339))
		s.started(ctx, w, r)
	}
	if r.End.After(now) {
		// the end may have moved (ended early, extended)
		_, _ = db.Exec(ctx, `UPDATE maintenance_occurrences SET end_ms = ? WHERE window_id = ? AND start_ms = ? AND ended_ms = 0`,
			endMS, w.ID, startMS)
		return
	}
	res, err = db.Exec(ctx, `UPDATE maintenance_occurrences SET ended_ms = ?, end_ms = ? WHERE window_id = ? AND start_ms = ? AND ended_ms = 0`,
		now.UnixMilli(), endMS, w.ID, startMS)
	if err != nil {
		s.logError("Maintenance window end not recorded:", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 1 {
		held := s.heldIn(ctx, w.ID, startMS, now.UnixMilli())
		s.audit(ctx, "maintenance_window_ended", "Window "+w.ID+": "+w.Name+", held "+strconv.Itoa(held)+" alerts")
		s.ended(ctx, w, r, held)
	}
}

// heldIn counts the alerts a window held from one time to another.
func (s *Service) heldIn(ctx context.Context, windowID string, fromMS, toMS int64) int {
	var n int
	_ = s.o.DB.QueryRow(ctx, `SELECT COUNT(*) FROM maintenance_alert_marks WHERE kind = 'window' AND window_id = ?
		AND created_ms >= ? AND created_ms <= ?`, windowID, fromMS, toMS).Scan(&n)
	return n
}

// started and ended are the hooks for what else a start and an end do.
func (s *Service) started(context.Context, *Window, Run)    {}
func (s *Service) ended(context.Context, *Window, Run, int) {}
