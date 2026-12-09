// Package renamed lists the request fields the formats standard renamed
// (their names now carry the unit). A request that still sends a field
// under its old name is refused with a message that names the new one, so
// a caller's value is never dropped for a default without an error. It is
// a refusal, not a compatibility shim: the old name is never read.
package renamed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// The places that take a renamed field: a group of routes or a message.
const (
	ScalingRelay      = "scaling relay"
	FleetTask         = "fleet task"
	AlertRule         = "alert rule"
	MaintenanceWindow = "maintenance window"
	FileTransfer      = "file transfer"
	NetworkTool       = "network tool"
	LDAP              = "LDAP settings"
	CDAPDelegation    = "CDAP delegation"
	ConnectionPolicy  = "connection policy"
	Availability      = "availability query"
	CDAPManifest      = "CDAP manifest"
	QualityReport     = "CDAP quality report"
	DeviceToken       = "device token"
	// The members 4.0.0 named in snake_case (docs/api-renames-4.0.0.md)
	UserAccount = "user account"
	DeviceList  = "device list"
	Device      = "device"
	// the old toml generator, the bundle list and a bundle's branding
	GeneratorConfig = "client generator config"
	BundleList      = "client bundle list"
	BundleBranding  = "client bundle branding"
	// the advanced settings files' restart and the managed configuration
	AdvancedRestart = "advanced settings restart"
	ManagedConfig   = "managed configuration"
	SMTPSettings    = "SMTP settings"
)

// Field is a request field under its old name and its name now.
type Field struct {
	Place, Old, New string
	// Unit says what the value is now, where the old name had another
	// unit or none
	Unit string
}

// Fields are all the request fields the formats standard renamed.
var Fields = []Field{
	{ScalingRelay, "max_bandwidth_mbps", "max_bandwidth_bps", "bits per second, not megabits"},
	{FleetTask, "timeout", "timeout_seconds", ""},
	{FleetTask, "hold_grace_min", "hold_grace_minutes", ""},
	{AlertRule, "cooldown_secs", "cooldown_seconds", ""},
	{MaintenanceWindow, "duration_min", "duration_minutes", ""},
	{MaintenanceWindow, "grace_min", "grace_minutes", ""},
	{FileTransfer, "size", "size_bytes", ""},
	{FileTransfer, "sizeBytes", "size_bytes", ""},
	{NetworkTool, "timeout", "timeout_ms", "milliseconds"},
	{LDAP, "conn_timeout_sec", "conn_timeout_seconds", ""},
	{CDAPDelegation, "duration", "duration_seconds", ""},
	{ConnectionPolicy, "max_session_duration", "max_session_duration_minutes", ""},
	{ConnectionPolicy, "idle_lock_timeout", "idle_lock_timeout_minutes", ""},
	{Availability, "tz_offset", "tz_offset_minutes", ""},
	{CDAPManifest, "heartbeat_interval", "heartbeat_interval_seconds", ""},
	{QualityReport, "bandwidth_kb", "bandwidth_bps", "bits per second, not kilobytes"},
	{QualityReport, "frame_loss", "frame_loss_percent", "0 to 100, not a fraction"},
	{DeviceToken, "expires_in", "expires_in_seconds", ""},
	{UserAccount, "groupGuids", "group_guids", ""},
	{UserAccount, "folderIds", "folder_ids", ""},
	{UserAccount, "peerIds", "peer_ids", ""},
	{UserAccount, "strategyGuid", "strategy_guid", ""},
	{UserAccount, "newPassword", "new_password", ""},
	{DeviceList, "hasNotes", "has_notes", ""},
	{DeviceList, "includeDeleted", "include_deleted", ""},
	{DeviceList, "sortBy", "sort_by", ""},
	{DeviceList, "sortOrder", "sort_order", ""},
	{Device, "newId", "new_id", ""},
	{Device, "folderId", "folder_id", ""},
	{Device, "groupGuids", "group_guids", ""},
	{Device, "deviceIds", "device_ids", ""},
	{GeneratorConfig, "serverHost", "server_host", ""},
	{GeneratorConfig, "serverPort", "server_port", ""},
	{GeneratorConfig, "relayHost", "relay_host", ""},
	{GeneratorConfig, "relayPort", "relay_port", ""},
	{GeneratorConfig, "clientName", "client_name", ""},
	{BundleList, "includeRevoked", "include_revoked", ""},
	{BundleList, "includeLegacy", "include_legacy", ""},
	{BundleBranding, "appName", "app_name", ""},
	{BundleBranding, "companyName", "company_name", ""},
	{BundleBranding, "relayHost", "relay_host", ""},
	{BundleBranding, "apiServer", "api_server", ""},
	{BundleBranding, "apiPort", "api_port", ""},
	{BundleBranding, "disableSettings", "disable_settings", ""},
	{BundleBranding, "shortText", "short_text", ""},
	{BundleBranding, "contactEmail", "contact_email", ""},
	{BundleBranding, "contactPhone", "contact_phone", ""},
	{BundleBranding, "contactUrl", "contact_url", ""},
	{BundleBranding, "logoDataUrl", "logo_data_url", ""},
	{BundleBranding, "primaryColor", "primary_color", ""},
	{BundleBranding, "accentColor", "accent_color", ""},
	{BundleBranding, "allowUnattended", "allow_unattended", ""},
	{BundleBranding, "installService", "install_service", ""},
	{BundleBranding, "autoStart", "autostart", ""},
	{BundleBranding, "defaultLang", "default_lang", ""},
	{BundleBranding, "serverHost", "server_host", ""},
	{BundleBranding, "useHttps", "use_https", ""},
	{BundleBranding, "productLabel", "product_label", ""},
	{BundleBranding, "hideProductType", "hide_product_type", ""},
	{AdvancedRestart, "fileId", "file_id", ""},
	{ManagedConfig, "dryRun", "dry_run", ""},
	{SMTPSettings, "tlsVerify", "tls_verify", ""},
}

// Refusal says which old field of place a request still sends, "" when it
// sends none; has reports whether the request has a member.
func Refusal(place string, has func(name string) bool) string {
	for _, f := range Fields {
		if f.Place == place && has(f.Old) {
			return Message(f)
		}
	}
	return ""
}

// Message is the refusal of a request that sends f under its old name.
func Message(f Field) string {
	if f.Unit != "" {
		return fmt.Sprintf("%s is now named %s (%s); send %s", f.Old, f.New, f.Unit, f.New)
	}
	return fmt.Sprintf("%s is now named %s; send %s", f.Old, f.New, f.New)
}

// InJSON is Refusal for a JSON object's members; text that is no object
// has none.
func InJSON(place string, raw []byte) string {
	var members map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimSpace(raw), &members) != nil {
		return ""
	}
	return Refusal(place, func(name string) bool { _, ok := members[name]; return ok })
}

// InQuery is Refusal for the parameters of a query.
// A parameter counts in its bracket forms too (tz_offset[]).
func InQuery(place string, q url.Values) string {
	return Refusal(place, func(name string) bool {
		for key := range q {
			if key == name || strings.HasPrefix(key, name+"[") {
				return true
			}
		}
		return false
	})
}
