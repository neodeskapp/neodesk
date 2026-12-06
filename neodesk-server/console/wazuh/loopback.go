package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

const (
	loopbackInterval = time.Hour
	heartbeatMaxAge  = 2 * time.Minute
)

type LoopbackResult struct {
	CheckedAt           httpx.MilliTime `json:"checked_at"`
	State               string          `json:"state"`
	Stage               string          `json:"stage"`
	Message             string          `json:"message"`
	Delay               float64         `json:"delay_seconds"`
	RecentNeoDeskAlerts *bool           `json:"recent_neodesk_alerts"`
}

type loopbackTiming struct {
	delivery, search, poll time.Duration
}

var defaultLoopbackTiming = loopbackTiming{delivery: 15 * time.Second, search: 40 * time.Second, poll: 2 * time.Second}

// TestEvents sends a heartbeat through the target's ordinary ordered
// queue. It never sends from the calling instance itself.
func (s *Service) TestEvents(ctx context.Context, queue *integrations.Service, id string) (LoopbackResult, error) {
	return s.testEvents(ctx, queue, id, defaultLoopbackTiming)
}

func (s *Service) testEvents(ctx context.Context, queue *integrations.Service, id string, timing loopbackTiming) (LoopbackResult, error) {
	c, err := s.Connection(ctx, id)
	if err != nil {
		return LoopbackResult{}, err
	}
	st, err := s.eventSettings(ctx, id)
	if err != nil {
		return LoopbackResult{}, err
	}
	start := s.o.Now()
	result := s.loopback(ctx, queue, c, st, start, timing)
	result.CheckedAt = httpx.MilliTime(start.UnixMilli())
	raw, _ := json.Marshal(result)
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err = affected(s.o.DB.Exec(writeCtx, `UPDATE wazuh_connections SET event_loopback = ?, event_loopback_at_ms = ?
		WHERE id = ? AND revision = ? AND event_loopback_at_ms <= ?`, string(raw), start.UnixMilli(), id, c.Revision, start.UnixMilli()))
	return result, err
}

func (s *Service) loopback(ctx context.Context, queue *integrations.Service, c *Connection, st EventSettings, start time.Time, timing loopbackTiming) LoopbackResult {
	unsent := LoopbackResult{State: "not_sent", Stage: "delivery"}
	target := s.eventView(ctx, c, st)
	switch target.State {
	case "disabled":
		unsent.Message = "The event target or its connection is switched off."
		return unsent
	case "unsupported", "unavailable":
		unsent.Message = target.Reason
		return unsent
	}
	nonce, err := newToken()
	if err != nil {
		unsent.Message = "NeoDesk could not create a heartbeat ID."
		return unsent
	}
	delivery, err := queue.QueueHeartbeat(ctx, EventSinkName, c.ID, c.OrgID, nonce)
	if err != nil {
		unsent.Message = "NeoDesk could not queue the heartbeat."
		return unsent
	}
	sendCtx, stopSend := context.WithTimeout(ctx, timing.delivery)
	err = waitForHeartbeatDelivery(sendCtx, queue, delivery, timing.poll)
	stopSend()
	if err != nil {
		unsent.Message = err.Error()
		return unsent
	}
	indexerFailed := LoopbackResult{State: "indexer_unreadable", Stage: "indexer"}
	if c.IndexerURL == "" || c.IndexerUser == "" || c.IndexerPasswordSealed == "" {
		indexerFailed.Message = "The heartbeat was sent. Add an indexer address and a reader login to look for it."
		return indexerFailed
	}
	client, err := s.Client(c)
	if err != nil {
		indexerFailed.Message = "The heartbeat was sent. NeoDesk could not open the indexer connection."
		return indexerFailed
	}
	readCtx, stopRead := context.WithTimeout(ctx, timing.search)
	defer stopRead()
	at := start.Add(-30 * time.Second)
	for {
		found, err := client.FindEvent(readCtx, nonce, at, s.o.Now().Add(30*time.Second))
		if err != nil {
			indexerFailed.Message = "The heartbeat was sent, but the indexer search did not complete successfully."
			return indexerFailed
		}
		if found {
			return LoopbackResult{State: "found", Stage: "complete", Message: "The heartbeat arrived in Wazuh.",
				Delay: max(0, s.o.Now().Sub(start).Seconds())}
		}
		if !waitForPoll(readCtx, timing.poll) {
			break
		}
	}
	missing := LoopbackResult{State: "not_found", Stage: "pipeline"}
	switch st.Mode {
	case ModeFile:
		missing.Message = "NeoDesk synced the heartbeat to the file. Check whether the Wazuh agent reads that path and the manager loaded the decoder and rules."
	case ModeAPI:
		missing.Message = "Wazuh's API accepted the heartbeat. Check whether the manager loaded the NeoDesk rules and sends alerts to the indexer."
	case ModeSyslog:
		missing.Message = "NeoDesk wrote the heartbeat to the syslog socket. Check whether the manager accepts that input and loaded the decoder and rules."
	}
	// The probe provides a clue without claiming that the other alerts
	// used the same target or transport.
	probeCtx, cancelProbe := context.WithTimeout(ctx, 3*time.Second)
	defer cancelProbe()
	now := s.o.Now()
	if recent, err := client.FindEvent(probeCtx, "", now.Add(-time.Hour), now.Add(30*time.Second)); err == nil {
		missing.RecentNeoDeskAlerts = &recent
		if recent {
			missing.Message += " The indexer has other recent NeoDesk alerts."
		} else {
			missing.Message += " The indexer has no NeoDesk alerts from the last hour."
		}
	}
	return missing
}

func waitForHeartbeatDelivery(ctx context.Context, queue *integrations.Service, id string, poll time.Duration) error {
	for {
		d, _, err := queue.Delivery(ctx, id)
		if err != nil && ctx.Err() == nil {
			return errors.New("NeoDesk could not read the heartbeat delivery.")
		}
		if d != nil {
			switch {
			case d.Status == integrations.StatusSucceeded:
				return nil
			case d.LastError != "":
				return errors.New(d.LastError)
			case d.Status != integrations.StatusPending:
				return errors.New("The heartbeat delivery ended before it was sent.")
			}
		}
		if !waitForPoll(ctx, poll) {
			return errors.New("The heartbeat did not reach the front of the event queue before the check timed out.")
		}
	}
}

func waitForPoll(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func loadLoopback(ctx context.Context, q store.Querier, id string) (*LoopbackResult, error) {
	var raw string
	if err := q.QueryRow(ctx, `SELECT event_loopback FROM wazuh_connections WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	var last LoopbackResult
	if err := json.Unmarshal([]byte(raw), &last); err != nil {
		return nil, err
	}
	return &last, nil
}

func (s *Service) dueLoopbacks(ctx context.Context) ([]string, error) {
	rows, err := s.o.DB.Query(ctx, `SELECT id FROM wazuh_connections
		WHERE event_enabled = 1 AND enabled = 1 AND event_loopback_at_ms <= ? ORDER BY event_loopback_at_ms, id`,
		s.o.Now().Add(-loopbackInterval).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RunEventLoopback checks each enabled target once an hour. It checks
// the stored timestamp each minute so a new lease holder keeps schedule.
func (s *Service) RunEventLoopback(ctx context.Context, queue *integrations.Service, held func() bool) {
	for ctx.Err() == nil {
		if held == nil || held() {
			if ids, err := s.dueLoopbacks(ctx); err == nil {
				for _, id := range ids {
					if ctx.Err() != nil || (held != nil && !held()) {
						break
					}
					_, _ = s.TestEvents(ctx, queue, id)
				}
			}
		}
		if !waitForPoll(ctx, time.Minute) {
			return
		}
	}
}

func heartbeatExpired(now time.Time, ev integrations.Event) bool {
	return ev.Type == integrations.IntegrationHeartbeat && now.Sub(ev.OccurredAt.Time) > heartbeatMaxAge
}
