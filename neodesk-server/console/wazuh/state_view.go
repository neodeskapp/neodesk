package wazuh

import (
	"context"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
)

type StateSyncView struct {
	State       string          `json:"state"`
	LastRun     httpx.MilliTime `json:"last_run_at"`
	LastSuccess httpx.MilliTime `json:"last_success_at"`
	DurationMS  int64           `json:"duration_ms"`
	Devices     int             `json:"device_count"`
	Requests    int             `json:"request_count"`
	Error       string          `json:"error"`
	Running     bool            `json:"running"`
}

func (s *Service) StateSyncs(ctx context.Context, c *Connection) (map[string]StateSyncView, error) {
	out := make(map[string]StateSyncView, 3)
	cl := newestClient()
	v := s.stateVersion(ctx, c, cl)
	for _, kind := range []string{SyncVulnerabilities, SyncSCA, SyncInventory} {
		st, err := s.SyncStateOf(ctx, c.ID, kind)
		if err != nil {
			return nil, err
		}
		state := stateAvailability(c, cl, v, kind)
		if state == "" {
			switch {
			case st.Error == errStateIndexMissing.Error():
				state = "index_missing"
			case st.Error != "":
				state = "error"
			case st.LastRunMS != 0:
				state = "available"
			default:
				state = "awaiting_sync"
			}
		}
		out[kind] = StateSyncView{state, httpx.MilliTime(st.LastRunMS), httpx.MilliTime(st.LastOKMS),
			st.DurationMS, st.DeviceCount, st.Requests, st.Error, st.Running}
	}
	return out, nil
}
