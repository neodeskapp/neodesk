package wazuh

import (
	"context"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
)

// AuditTypes tells the audit feed which types to queue for server
// connections. Organization connections never subscribe to this feed.
func (k *eventSink) AuditTypes(ctx context.Context) ([]integrations.Type, error) {
	rows, err := k.wazuh.o.DB.Query(ctx, `SELECT event_settings FROM wazuh_connections
		WHERE event_enabled = 1 AND enabled = 1 AND scope = 'server'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []integrations.Type
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		st, err := readEventSettings(raw)
		if err != nil {
			return nil, err
		}
		if len(st.Events) == 0 {
			return integrations.Types, nil
		}
		out = append(out, st.Events...)
	}
	return out, rows.Err()
}
