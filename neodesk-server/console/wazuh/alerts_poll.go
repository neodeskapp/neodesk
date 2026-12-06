package wazuh

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// The alert poller (B3). Each connection with an indexer and the import
// switched on is asked every AlertPollEvery, on the instance that holds
// the lease wazuh-sync, under the claim of its sync of kind SyncAlerts
// (wazuh_syncs), like the agent sync.
//
// It reads wazuh-alerts-* in the order time, manager, alert id with
// search_after, from the position of the last alert it read
// (wazuh_cursors). An alert is one row of wazuh_alerts or joins a storm's
// row; its key (connection, manager, alert id) is kept in
// wazuh_alert_keys, so reading it again changes nothing. A page and the
// cursor's move go into one transaction, which holds only while the poll
// still holds its claim, the connection still reads the same indexer
// with the import on, and the cursor is where the poll read it: a poll
// that lost its claim to another instance writes nothing, and the other
// goes on from the cursor it finds.
//
// The indexer can take an alert in after later ones were read (Filebeat
// delivers in batches, a cluster's nodes each on their own). Once the
// main walk is caught up, a second walk reads the AlertOverlap before the
// cursor again, page by page across polls (recheck_*), and keeps what is
// new. During a storm the main walk takes the budget first: the overlap
// is read again once it has caught up.
//
// Budget: the poller takes a quarter of the connection's request budget
// (alertPages): with the default of 30 a minute, two requests a poll,
// eight a minute. When the indexer has more than that, the cursor falls
// behind and catches up when the alerts slow down; nothing is skipped,
// and neodesk_wazuh_alert_lag_seconds shows how far behind it is. A poll
// that can't get a token from the budget (an installer run, a rate limit)
// counts as behind, not as an error.

// ErrAlertsOff is a poll asked of a connection that is off, has no
// indexer or has the import off.
var ErrAlertsOff = errors.New("wazuh: the alert import is off for this connection")

// ImportedAlert is a row the alert rules decide on: the first alert of
// a row, never one that joined a storm.
type ImportedAlert struct {
	RowID          int64
	ConnectionID   string
	ConnectionName string
	Manager        string
	AlertID        string
	TimeMS         int64
	AgentID        string
	AgentName      string
	DeviceID       string
	OrgID          string
	Level          int
	RuleID         string
	Description    string
	Groups         []string
	MITRE          []string
	AboutNeoDesk   bool
	OwnEvent       bool
	Link           string
}

// AlertRaiser is what decides on imported alerts: the alert rules.
type AlertRaiser interface {
	// RaiseWazuh decides on each alert; an error leaves them all to the
	// next poll (an alert raised twice is refused by its rule's
	// external_id).
	RaiseWazuh(ctx context.Context, alerts []ImportedAlert) error
	// ImportSwitchedOn is called when a connection's import starts: the
	// first one makes the default rule.
	ImportSwitchedOn(ctx context.Context) error
}

// SetAlertRaiser names what decides on imported alerts; nil decides
// nothing, and the rows are kept without being raised.
func (s *Service) SetAlertRaiser(r AlertRaiser) {
	s.mu.Lock()
	s.raiser = r
	s.mu.Unlock()
}

func (s *Service) alertRaiser() AlertRaiser {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.raiser
}

// AlertPollResult is what one poll did.
type AlertPollResult struct {
	ConnectionID string `json:"connection_id"`
	// New counts new rows, Collapsed alerts that joined a storm's row,
	// Duplicates alerts read before, NeoDesk new rows about NeoDesk's own
	// events, Skipped alerts without a usable level, Hidden members left
	// out.
	New        int `json:"new_count"`
	Collapsed  int `json:"collapsed_count"`
	Duplicates int `json:"duplicate_count"`
	NeoDesk    int `json:"neodesk_count"`
	Skipped    int `json:"skipped_count"`
	Hidden     int `json:"hidden_count"`
	Raised     int `json:"raised_count"`
	Requests   int `json:"request_count"`
	// CaughtUp is true when the main walk read everything there was;
	// Behind when it stopped at the end of its share of the budget.
	CaughtUp   bool   `json:"caught_up"`
	Behind     bool   `json:"behind"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error"`
}

// alertImportOn reports whether a connection's alerts are read.
func alertImportOn(c *Connection) bool {
	return c.Enabled && c.Sync.Alerts && c.IndexerURL != "" && c.IndexerUser != "" && c.IndexerPasswordSealed != ""
}

// alertPages is the poller's share of a connection's budget: a quarter
// of a minute's requests, spread over the polls of that minute, at least
// one request a poll.
func alertPages(c *Connection) int {
	perPoll := float64(max(c.Budget, 1)) / 4 * AlertPollEvery.Seconds() / 60
	return max(1, int(math.Ceil(perPoll)))
}

// PollAlertsNow runs one poll of a connection unless one runs already
// (ErrSyncRunning).
func (s *Service) PollAlertsNow(ctx context.Context, connID string) (*AlertPollResult, error) {
	c, err := loadConnection(ctx, s.o.DB, connID)
	if err != nil {
		return nil, err
	}
	if !alertImportOn(c) {
		return nil, ErrAlertsOff
	}
	if s.orgMissing(ctx, c) {
		return nil, errOrgGone
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	if !s.claimSyncFor(ctx, connID, SyncAlerts, token, alertPollClaim) {
		return nil, ErrSyncRunning
	}
	base := context.WithoutCancel(ctx)
	wazuhCtx, cancelWazuh := context.WithTimeout(base, alertPollDeadline-10*time.Second)
	defer cancelWazuh()
	var requests int64
	wazuhCtx = withRequestCounter(wazuhCtx, &requests)
	dbCtx, cancelDB := context.WithTimeout(base, alertPollDeadline)
	defer cancelDB()
	started := s.o.Now()
	run := &syncRun{connID: c.ID, gen: c.InventoryGen, token: token, kind: SyncAlerts}
	res := s.pollAlerts(wazuhCtx, dbCtx, c, run, &requests)
	res.Requests = int(atomic.LoadInt64(&requests))
	res.DurationMS = s.o.Now().Sub(started).Milliseconds()
	final, cancelFinal := context.WithTimeout(base, 15*time.Second)
	defer cancelFinal()
	notes := []string{}
	if res.Behind {
		notes = append(notes, "behind: the poll used its share of the request budget")
	}
	s.storeSync(final, c, run, SyncAlerts, started, &SyncResult{Complete: res.CaughtUp, Requests: res.Requests,
		DurationMS: res.DurationMS, Hidden: res.Hidden, Error: res.Error, Notes: notes})
	s.releaseSync(final, connID, SyncAlerts, token)
	s.metrics.alertPoll(c.ID, res)
	return res, nil
}

// pollAlerts is one poll: the cursor (made afresh at a switch-on), the
// main walk, the overlap's walk once caught up, and the rules.
func (s *Service) pollAlerts(wazuhCtx, dbCtx context.Context, c *Connection, run *syncRun, requests *int64) *AlertPollResult {
	res := &AlertPollResult{ConnectionID: c.ID}
	fail := func(err error) *AlertPollResult {
		if errors.Is(err, errSuperseded) {
			res.Error = errSuperseded.Error()
		} else if res.Error == "" {
			res.Error = err.Error()
		}
		return res
	}
	cl, err := s.clientFor(c)
	if err != nil {
		return fail(err)
	}
	st, err := s.alertSettings(dbCtx, s.o.DB, c.ID)
	if err != nil {
		return fail(err)
	}
	own, _ := s.installationID(dbCtx)
	cur, err := loadCursor(dbCtx, s.o.DB, c.ID)
	if err != nil {
		return fail(err)
	}
	now := s.o.Now()
	if cur == nil || cur.Epoch != st.Epoch || cur.IndexerURL != c.IndexerURL {
		if cur, err = s.startCursor(dbCtx, c, run, st, now); err != nil {
			return fail(err)
		}
		if r := s.alertRaiser(); r != nil {
			if err := r.ImportSwitchedOn(dbCtx); err != nil {
				res.Error = "the default alert rule can't be made: " + err.Error()
			}
		}
	}
	w := &alertWalk{s: s, c: c, run: run, cl: cl, own: own, res: res, cur: cur, now: now,
		to: now.Add(AlertFutureSkew), limit: alertPages(c), requests: requests, size: alertPageSize, agents: map[string]agentLink{}}
	if err := w.main(wazuhCtx, dbCtx); err != nil {
		if budgetShort(err) {
			res.Behind = true
		} else {
			return fail(err)
		}
	}
	if res.CaughtUp {
		if err := w.recheck(wazuhCtx, dbCtx); err != nil && !budgetShort(err) {
			return fail(err)
		}
	}
	n, err := s.raisePending(dbCtx, c)
	res.Raised = n
	if err != nil && res.Error == "" {
		res.Error = "the alert rules failed: " + err.Error()
	}
	return res
}

// budgetShort reports whether a request didn't go out because the
// connection's budget had no token in time: the poll is behind, not
// broken.
func budgetShort(err error) bool {
	var req *RequestError
	if errors.As(err, &req) && (req.Kind == KindRateLimited || (req.Kind == KindUnreachable && req.Status == 0 &&
		strings.Contains(req.Message, "request budget"))) {
		return true
	}
	return errors.Is(err, errPollShare)
}

// errPollShare ends a walk that used its share of the budget.
var errPollShare = errors.New("the poll used its share of the request budget")

// startCursor makes the cursor of a switch-on: the first poll reads from
// now, or BackfillHours back.
func (s *Service) startCursor(ctx context.Context, c *Connection, run *syncRun, st AlertSettings, now time.Time) (*cursor, error) {
	start := now.Add(-time.Duration(st.BackfillHours) * time.Hour)
	cur := &cursor{Epoch: st.Epoch, IndexerURL: c.IndexerURL, StartedMS: now.UnixMilli(), StartMS: start.UnixMilli(), Pos: AlertPos{TimeMS: start.UnixMilli()}}
	err := s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		if err := run.guard(ctx, tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO wazuh_cursors (connection_id, epoch, indexer_url, started_ms, start_ms, pos_ms, pos_manager, pos_id,
			recheck_ms, recheck_manager, recheck_id, caught_up_ms, imported_count, collapsed_count, neodesk_count, skipped_count, pruned_count)
			VALUES (?, ?, ?, ?, ?, ?, '', '', 0, '', '', 0, 0, 0, 0, 0, 0)
			ON CONFLICT (connection_id) DO UPDATE SET epoch = excluded.epoch, indexer_url = excluded.indexer_url,
			started_ms = excluded.started_ms, start_ms = excluded.start_ms, pos_ms = excluded.pos_ms, pos_manager = '', pos_id = '',
			recheck_ms = 0, recheck_manager = '', recheck_id = '', caught_up_ms = 0`,
			c.ID, cur.Epoch, cur.IndexerURL, cur.StartedMS, cur.StartMS, cur.Pos.TimeMS)
		return err
	})
	return cur, err
}

// agentLink is the device an agent is linked to, and the organization
// of its row.
type agentLink struct{ device, org string }

// alertWalk is one poll's walks.
type alertWalk struct {
	s        *Service
	c        *Connection
	run      *syncRun
	cl       Client
	own      string
	res      *AlertPollResult
	cur      *cursor
	now, to  time.Time
	limit    int
	requests *int64
	// size is the page size, halved for answers too large to read
	size   int
	agents map[string]agentLink
}

func (w *alertWalk) budgetLeft() bool { return int(atomic.LoadInt64(w.requests)) < w.limit }

// read asks for one page, halving the page for an answer too large to
// read, then reading less of each alert, then only its position: an
// alert too large to read whole is passed by its position, never read
// again and again.
//
// It answers the page and the size it was asked with; after a page that
// was read whole the size grows back towards AlertPageSize.
func (w *alertWalk) read(ctx context.Context, q AlertQuery) (*AlertPage, int, error) {
	shape := AlertFull
	for {
		if !w.budgetLeft() {
			return nil, 0, errPollShare
		}
		size := w.size
		q.Size, q.Shape = size, shape
		p, err := w.cl.Alerts(ctx, q)
		var req *RequestError
		if err == nil {
			if shape == AlertFull {
				w.size = min(alertPageSize, w.size*2)
			}
			return p, size, nil
		}
		if !errors.As(err, &req) || req.Kind != KindTooLarge {
			return nil, 0, err
		}
		switch {
		case w.size > 1:
			w.size /= 2
		case shape < AlertKeyOnly:
			shape++
		default:
			return nil, 0, err
		}
	}
}

// check refuses a page that doesn't move forward in order or holds
// alerts outside the time asked for: an indexer that answers the same
// page forever stops here instead of in a loop.
func checkPage(p *AlertPage, after *AlertPos, from, to time.Time, size int) error {
	if len(p.Alerts) > size {
		return &RequestError{Target: TargetIndexer, Kind: KindInvalid, Message: "the indexer answered more alerts than NeoDesk asked for"}
	}
	prev := after
	for i := range p.Alerts {
		pos := p.Alerts[i].Pos
		if prev != nil && !prev.Less(pos) {
			return &RequestError{Target: TargetIndexer, Kind: KindInvalid, Message: "the indexer answered alerts out of order or the same alerts again"}
		}
		if pos.TimeMS < from.UnixMilli() || pos.TimeMS > to.UnixMilli() {
			return &RequestError{Target: TargetIndexer, Kind: KindInvalid, Message: "the indexer answered alerts outside the time NeoDesk asked for"}
		}
		prev = &p.Alerts[i].Pos
	}
	return nil
}

// main reads from the cursor until a page is short (caught up) or the
// share is used.
func (w *alertWalk) main(wazuhCtx, dbCtx context.Context) error {
	for {
		after := w.cur.Pos
		q := AlertQuery{After: &after, From: time.UnixMilli(after.TimeMS), To: w.to, MinLevel: w.c.MinLevel}
		p, size, err := w.read(wazuhCtx, q)
		if err != nil {
			return err
		}
		if err := checkPage(p, &after, q.From, q.To, size); err != nil {
			return err
		}
		caughtUp := len(p.Alerts) < size
		next := after
		if n := len(p.Alerts); n > 0 {
			next = p.Alerts[n-1].Pos
		}
		err = w.store(dbCtx, p, func(ctx context.Context, tx *store.Tx) error {
			caught := ""
			args := []any{next.TimeMS, next.Manager, next.ID}
			if caughtUp {
				caught = `, caught_up_ms = ?`
				args = append(args, w.now.UnixMilli())
			}
			return affected(tx.Exec(ctx, `UPDATE wazuh_cursors SET pos_ms = ?, pos_manager = ?, pos_id = ?`+caught+`
				WHERE connection_id = ? AND epoch = ? AND pos_ms = ? AND pos_manager = ? AND pos_id = ?`,
				append(args, w.c.ID, w.cur.Epoch, after.TimeMS, after.Manager, after.ID)...))
		})
		if err != nil {
			return err
		}
		w.cur.Pos = next
		if caughtUp {
			w.res.CaughtUp = true
			w.cur.CaughtUpMS = w.now.UnixMilli()
			return nil
		}
	}
}

// recheck reads the overlap before the cursor again, from where the last
// poll left it, while the share lasts. The walk starts again at the
// overlap's beginning once it reached the cursor.
func (w *alertWalk) recheck(wazuhCtx, dbCtx context.Context) error {
	// Never before where the import started: an alert from before the
	// switch-on is not read, however late the overlap looks
	from := time.UnixMilli(max(w.cur.Pos.TimeMS-AlertOverlap.Milliseconds(), w.cur.StartMS))
	for w.budgetLeft() {
		was := w.cur.Recheck
		var after *AlertPos
		if was.TimeMS >= from.UnixMilli() && was.Manager != "" {
			after = &was
		}
		q := AlertQuery{After: after, From: from, To: time.UnixMilli(w.cur.Pos.TimeMS), MinLevel: w.c.MinLevel}
		p, size, err := w.read(wazuhCtx, q)
		if err != nil {
			return err
		}
		if err := checkPage(p, after, q.From, q.To, size); err != nil {
			return err
		}
		done := len(p.Alerts) < size
		var next AlertPos
		if !done {
			next = p.Alerts[len(p.Alerts)-1].Pos
		}
		err = w.store(dbCtx, p, func(ctx context.Context, tx *store.Tx) error {
			return affected(tx.Exec(ctx, `UPDATE wazuh_cursors SET recheck_ms = ?, recheck_manager = ?, recheck_id = ?
				WHERE connection_id = ? AND epoch = ? AND recheck_ms = ? AND recheck_manager = ? AND recheck_id = ?`,
				next.TimeMS, next.Manager, next.ID, w.c.ID, w.cur.Epoch, was.TimeMS, was.Manager, was.ID))
		})
		if err != nil {
			return err
		}
		w.cur.Recheck = next
		if done {
			return nil
		}
	}
	return nil
}

// store writes a page and moves its walk in one transaction, which holds
// only while the poll still holds its claim and the connection still
// reads this indexer with the import on (moved checks the walk's own
// position).
func (w *alertWalk) store(ctx context.Context, p *AlertPage, moved func(context.Context, *store.Tx) error) error {
	s, c := w.s, w.c
	var page AlertPollResult
	err := s.o.DB.InTx(ctx, func(tx *store.Tx) error {
		page = AlertPollResult{}
		if err := w.run.guard(ctx, tx); err != nil {
			return err
		}
		if err := affected(tx.Exec(ctx, `UPDATE wazuh_connections SET sync_alerts = sync_alerts WHERE id = ? AND sync_alerts = 1
			AND enabled = 1 AND indexer_url = ?`, c.ID, c.IndexerURL)); err != nil {
			return errSuperseded
		}
		if err := moved(ctx, tx); err != nil {
			if errors.Is(err, ErrChanged) {
				return errSuperseded
			}
			return err
		}
		for _, doc := range p.Alerts {
			if err := w.storeOne(ctx, tx, doc, &page); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE wazuh_cursors SET imported_count = imported_count + ?, collapsed_count = collapsed_count + ?,
			neodesk_count = neodesk_count + ?, skipped_count = skipped_count + ? WHERE connection_id = ?`,
			page.New, page.Collapsed, page.NeoDesk, page.Skipped, c.ID)
		return err
	})
	if err != nil {
		return err
	}
	w.res.New += page.New
	w.res.Collapsed += page.Collapsed
	w.res.Duplicates += page.Duplicates
	w.res.NeoDesk += page.NeoDesk
	w.res.Skipped += page.Skipped
	w.res.Hidden += page.Hidden
	w.cur.Imported += int64(page.New)
	return nil
}

// storeOne keeps one alert: nothing when its key is known, a storm's row
// counted up when it belongs to one, else a new row.
func (w *alertWalk) storeOne(ctx context.Context, tx *store.Tx, doc AlertDoc, page *AlertPollResult) error {
	c := w.c
	// The key first: an alert read again, also one that can't be kept,
	// changes nothing and counts once
	t := doc.Pos.TimeMS
	added, err := tx.Exec(ctx, `INSERT INTO wazuh_alert_keys (connection_id, manager, alert_id, row_id, time_ms) VALUES (?, ?, ?, 0, ?)
		ON CONFLICT DO NOTHING`, c.ID, doc.Pos.Manager, doc.Pos.ID, t)
	if err != nil {
		return err
	}
	if n, _ := added.RowsAffected(); n == 0 {
		page.Duplicates++
		return nil
	}
	a, ok := cleanAlert(doc, w.own)
	if !ok {
		page.Skipped++
		return nil
	}
	page.Hidden += a.Hidden
	var rowID int64
	if a.AgentID != "" && a.RuleID != "" {
		err := tx.QueryRow(ctx, `SELECT id FROM wazuh_alerts WHERE connection_id = ? AND agent_id = ? AND rule_id = ?
			AND last_ms >= ? AND first_ms <= ? AND first_ms >= ? ORDER BY last_ms DESC, id DESC LIMIT 1`,
			c.ID, a.AgentID, a.RuleID, t-StormGap.Milliseconds(), t+StormGap.Milliseconds(), t-StormSpan.Milliseconds()).Scan(&rowID)
		if err != nil && !isNoRows(err) {
			return err
		}
	}
	if rowID != 0 {
		if _, err := tx.Exec(ctx, `UPDATE wazuh_alerts SET alert_count = alert_count + 1,
			first_ms = CASE WHEN first_ms > ? THEN ? ELSE first_ms END, last_ms = CASE WHEN last_ms < ? THEN ? ELSE last_ms END
			WHERE id = ?`, t, t, t, t, rowID); err != nil {
			return err
		}
		page.Collapsed++
	} else {
		link, err := w.link(ctx, tx, a.AgentID)
		if err != nil {
			return err
		}
		raise := RaiseNone
		// Alerts from before the switch-on (a backfill) are kept, not raised
		if w.s.alertRaiser() != nil && t >= w.cur.StartedMS {
			raise = RaisePending
		}
		err = tx.QueryRow(ctx, `INSERT INTO wazuh_alerts (connection_id, manager, alert_id, time_ms, first_ms, last_ms, alert_count,
			imported_ms, agent_id, agent_name, device_id, org_id, level, rule_id, description, rule_groups, mitre, data, doc_index, doc_id,
			about_neodesk, own_event, hidden_count, raise_state) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			RETURNING id`,
			c.ID, a.Pos.Manager, a.Pos.ID, t, t, t, w.now.UnixMilli(), a.AgentID, a.AgentName, link.device, nullable(link.org),
			a.Level, a.RuleID, a.Description, joinList(a.Groups), joinList(a.MITRE), a.Data, a.Index, a.DocID,
			boolInt(a.AboutNeoDesk), boolInt(a.OwnEvent), a.Hidden, raise).Scan(&rowID)
		if err != nil {
			return err
		}
		page.New++
		if a.AboutNeoDesk {
			page.NeoDesk++
		}
	}
	_, err = tx.Exec(ctx, `UPDATE wazuh_alert_keys SET row_id = ? WHERE connection_id = ? AND manager = ? AND alert_id = ?`,
		rowID, c.ID, a.Pos.Manager, a.Pos.ID)
	return err
}

// link is the device an agent is linked to now, and the organization the
// row is written with (design rule 7): the connection's for a connection
// of an organization, else the linked device's, none for an agent that
// isn't linked.
func (w *alertWalk) link(ctx context.Context, tx *store.Tx, agentID string) (agentLink, error) {
	if l, ok := w.agents[agentID]; ok {
		return l, nil
	}
	var l agentLink
	if agentID != "" {
		var org *string
		err := tx.QueryRow(ctx, `SELECT device_id, org_id FROM wazuh_agents WHERE connection_id = ? AND agent_id = ? AND gone_ms = 0`,
			w.c.ID, agentID).Scan(&l.device, &org)
		if err != nil && !isNoRows(err) {
			return l, err
		}
		if org != nil && l.device != "" {
			l.org = *org
		}
	}
	if w.c.Scope == ScopeOrganization {
		l.org = w.c.OrgID
	}
	w.agents[agentID] = l
	return l, nil
}

// alertPageSize is AlertPageSize; tests lower it.
var alertPageSize = AlertPageSize

// maxRaiseAge is how old a row waiting for the rules may be: an older one
// (the server was down for a day) is marked done without raising.
const maxRaiseAge = 24 * time.Hour

// raisePending hands the rows waiting for the rules to the raiser, at
// most 200 a poll, oldest first, and marks them done once it took them.
func (s *Service) raisePending(ctx context.Context, c *Connection) (int, error) {
	r := s.alertRaiser()
	if r == nil {
		return 0, nil
	}
	cutoff := s.o.Now().Add(-maxRaiseAge).UnixMilli()
	if _, err := s.o.DB.Exec(ctx, `UPDATE wazuh_alerts SET raise_state = ? WHERE connection_id = ? AND raise_state = ? AND imported_ms < ?`,
		RaiseDone, c.ID, RaisePending, cutoff); err != nil {
		return 0, err
	}
	rows, err := s.queryAlerts(ctx, `connection_id = ? AND raise_state = ? ORDER BY id LIMIT 200`, c.ID, RaisePending)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	out := make([]ImportedAlert, 0, len(rows))
	ids := make([]string, 0, len(rows))
	for _, a := range rows {
		out = append(out, ImportedAlert{RowID: a.ID, ConnectionID: c.ID, ConnectionName: c.Name, Manager: a.Manager, AlertID: a.AlertID,
			TimeMS: a.TimeMS, AgentID: a.AgentID, AgentName: a.AgentName, DeviceID: a.DeviceID, OrgID: a.OrgID, Level: a.Level,
			RuleID: a.RuleID, Description: a.Description, Groups: a.Groups, MITRE: a.MITRE, AboutNeoDesk: a.AboutNeoDesk,
			OwnEvent: a.OwnEvent, Link: dashboardLink(c, a)})
		ids = append(ids, strconv.FormatInt(a.ID, 10))
	}
	if err := r.RaiseWazuh(ctx, out); err != nil {
		return 0, err
	}
	_, err = s.o.DB.Exec(ctx, `UPDATE wazuh_alerts SET raise_state = ? WHERE raise_state = ? AND id IN (`+strings.Join(ids, ",")+`)`,
		RaiseDone, RaisePending)
	return len(out), err
}

func (s *Service) queryAlerts(ctx context.Context, where string, args ...any) ([]*AlertRow, error) {
	rows, err := s.o.DB.Query(ctx, `SELECT `+alertColumns+` FROM wazuh_alerts WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AlertRow
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// dashboardLink opens the alert in the Wazuh dashboard's document view,
// "" without a dashboard address or the alert's place in the indexer.
func dashboardLink(c *Connection, a *AlertRow) string {
	if c.DashboardURL == "" || a.DocIndex == "" || a.DocID == "" {
		return ""
	}
	return c.DashboardURL + "/app/discover#/doc/wazuh-alerts-*/" + a.DocIndex + "?id=" + a.DocID
}

// ---- the job

// RunAlertImport polls each connection whose import is on, every
// AlertPollEvery, on the instance that holds the lease wazuh-sync, at
// most four at a time, until ctx ends.
func (s *Service) RunAlertImport(ctx context.Context) {
	t := time.NewTicker(AlertPollEvery / 3)
	defer t.Stop()
	var running sync.Map
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		if s.o.SyncLease == nil || s.o.SyncLease() {
			for _, id := range s.alertsDue(ctx) {
				if _, busy := running.LoadOrStore(id, true); busy {
					continue
				}
				select {
				case sem <- struct{}{}:
				default:
					running.Delete(id)
					continue
				}
				wg.Add(1)
				go func(id string) {
					defer func() { <-sem; running.Delete(id); wg.Done() }()
					_, _ = s.PollAlertsNow(ctx, id)
				}(id)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// alertsDue lists the connections whose import is on and whose last poll
// is AlertPollEvery or longer ago.
func (s *Service) alertsDue(ctx context.Context) []string {
	conns, err := listConnections(ctx, s.o.DB)
	if err != nil {
		return nil
	}
	now := s.o.Now().UnixMilli()
	var out []string
	for _, c := range conns {
		if !alertImportOn(c) {
			continue
		}
		st, err := s.SyncStateOf(ctx, c.ID, SyncAlerts)
		if err != nil || now-st.LastRunMS < AlertPollEvery.Milliseconds() {
			continue
		}
		out = append(out, c.ID)
	}
	return out
}

type alertLag struct {
	connection string
	seconds    float64
}

// alertLags reads the lag of every connection whose import is on.
func (s *Service) alertLags(ctx context.Context) []alertLag {
	rows, err := s.o.DB.Query(ctx, `SELECT c.id, k.caught_up_ms, k.started_ms FROM wazuh_connections c JOIN wazuh_cursors k ON k.connection_id = c.id
		WHERE c.enabled = 1 AND c.sync_alerts = 1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	now := s.o.Now().UnixMilli()
	var out []alertLag
	for rows.Next() {
		var id string
		var caught, started int64
		if rows.Scan(&id, &caught, &started) != nil {
			return out
		}
		out = append(out, alertLag{id, lagSeconds(now, caught, started)})
	}
	return out
}

func lagSeconds(now, caughtUp, started int64) float64 {
	since := caughtUp
	if since == 0 {
		since = started
	}
	return float64(max(0, now-since)) / 1000
}
