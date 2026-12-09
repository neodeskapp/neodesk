package catalogue

// Which rows an organization's Wazuh connection receives. An event or an
// audit entry reaches an organization's event target only when it names
// that organization (the event's organization; an audit entry's, from its
// references) and its row is not server-wide: what concerns the whole
// server (its settings, accounts and sign-ins, the server's own
// detections, the delivery to Wazuh) stays with the server's targets.
//
// Every category answers; a row may answer otherwise than its category.

// serverWideCategories is each category's answer.
var serverWideCategories = map[Category]bool{
	Session:     false,
	SignIn:      true,
	Admin:       true,
	Fleet:       false,
	Device:      false,
	Security:    true,
	Response:    false,
	Alert:       false,
	Support:     false,
	Integration: true,
}

// organizationRows are rows of a server-wide category that an
// organization receives when they name it: what is done on an
// organization's own Wazuh connection.
var organizationRows = map[string]bool{
	"wazuh_connection_changed": true, "wazuh_connection_created": true, "wazuh_connection_deleted": true,
	"wazuh_connection_set_up": true, "wazuh_connection_tested": true, "wazuh_events_changed": true, "wazuh_events_tested": true,
	"wazuh_pack_install_failed": true, "wazuh_pack_installed": true, "wazuh_pack_uninstall_failed": true,
	"wazuh_pack_uninstalled": true, "wazuh_pack_staged": true, "wazuh_agent_linked": true, "wazuh_agent_unlinked": true,
	"wazuh_suggestion_confirmed": true, "wazuh_suggestion_rejected": true, "wazuh_agents_synced": true,
	"wazuh_fields_kept": true, "wazuh_fields_released": true, "wazuh_alert_import_changed": true, "wazuh_sca_read": true,
}

// ServerWide reports whether the row concerns the whole server, so that
// no organization's target receives it; known is false for a row whose
// category gives no answer.
func (r Row) ServerWide() (serverWide, known bool) {
	if organizationRows[r.Key] {
		return false, true
	}
	serverWide, known = serverWideCategories[r.Category]
	return serverWide, known
}

// ServerWideOf answers ServerWide for an event type or an audit action;
// a key the catalogue doesn't have is server-wide.
func ServerWideOf(kind Kind, key string) bool {
	r, ok := Lookup(kind, key)
	if !ok {
		return true
	}
	wide, known := r.ServerWide()
	return wide || !known
}
