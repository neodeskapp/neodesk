// Package renamed lists the request fields the formats standard renamed
// (their names now carry the unit) and the members NeoDesk 4.0.0 named in
// snake_case. A request that still sends a field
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
	ScalingRelay = "scaling relay"
	FleetTask    = "fleet task"
	// The filters of the fleet lists (tasks, compliance)
	FleetList         = "fleet list"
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
	// The settings of the console's branding, its profiles and their
	// reset (snake_case since 4.0.0), at any depth of the body
	Branding = "branding settings"
	// The restore's parts and the scheduled backup's settings
	Backup = "backup and restore"
	// The server attestation badge's texts
	Attestation = "attestation badge"
	// An account's accessibility settings
	Accessibility = "accessibility settings"
	// The in-app update's install and restore
	Updates = "updates"
	// The wires and the nodes' settings of a CDAP Studio flow, at any
	// depth of its flow_json
	StudioFlow = "CDAP Studio flow"
	// The console's sign-in, its second factor and the password changes
	SignIn = "sign-in"
)

// Field is a request field under its old name and its name now.
type Field struct {
	Place, Old, New string
	// Unit says what the value is now, where the old name had another
	// unit or none
	Unit string
}

// Fields are all the request fields the formats standard renamed, and the
// members NeoDesk 4.0.0 named in snake_case.
var Fields = []Field{
	{ScalingRelay, "max_bandwidth_mbps", "max_bandwidth_bps", "bits per second, not megabits"},
	{FleetTask, "timeout", "timeout_seconds", ""},
	{FleetTask, "hold_grace_min", "hold_grace_minutes", ""},
	{FleetList, "orgId", "org_id", ""},
	{FleetList, "deviceId", "device_id", ""},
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
	{Branding, "accentBlue", "accent_blue", ""},
	{Branding, "accentBlueHover", "accent_blue_hover", ""},
	{Branding, "accentBlueMuted", "accent_blue_muted", ""},
	{Branding, "accentGreen", "accent_green", ""},
	{Branding, "accentGreenHover", "accent_green_hover", ""},
	{Branding, "accentGreenMuted", "accent_green_muted", ""},
	{Branding, "accentPurple", "accent_purple", ""},
	{Branding, "accentPurpleHover", "accent_purple_hover", ""},
	{Branding, "accentPurpleMuted", "accent_purple_muted", ""},
	{Branding, "accentRed", "accent_red", ""},
	{Branding, "accentRedHover", "accent_red_hover", ""},
	{Branding, "accentRedMuted", "accent_red_muted", ""},
	{Branding, "accentYellow", "accent_yellow", ""},
	{Branding, "accentYellowHover", "accent_yellow_hover", ""},
	{Branding, "accentYellowMuted", "accent_yellow_muted", ""},
	{Branding, "agentBgColor", "agent_bg_color", ""},
	{Branding, "agentBgGradient", "agent_bg_gradient", ""},
	{Branding, "agentBgImageUrl", "agent_bg_image_url", ""},
	{Branding, "agentBgOverlay", "agent_bg_overlay", ""},
	{Branding, "agentBgSize", "agent_bg_size", ""},
	{Branding, "agentBgType", "agent_bg_type", ""},
	{Branding, "agentShowPoweredBy", "agent_show_powered_by", ""},
	{Branding, "appDescription", "app_description", ""},
	{Branding, "appName", "app_name", ""},
	{Branding, "appearanceSchemaVersion", "appearance_schema_version", ""},
	{Branding, "bgBlur", "bg_blur", ""},
	{Branding, "bgColor", "bg_color", ""},
	{Branding, "bgElevated", "bg_elevated", ""},
	{Branding, "bgGradient", "bg_gradient", ""},
	{Branding, "bgImageUrl", "bg_image_url", ""},
	{Branding, "bgOverlay", "bg_overlay", ""},
	{Branding, "bgPrimary", "bg_primary", ""},
	{Branding, "bgSecondary", "bg_secondary", ""},
	{Branding, "bgSize", "bg_size", ""},
	{Branding, "bgTertiary", "bg_tertiary", ""},
	{Branding, "bgType", "bg_type", ""},
	{Branding, "borderPrimary", "border_primary", ""},
	{Branding, "borderSecondary", "border_secondary", ""},
	{Branding, "brandingMode", "branding_mode", ""},
	{Branding, "customCss", "custom_css", ""},
	{Branding, "customCssEnabled", "custom_css_enabled", ""},
	{Branding, "dangerHover", "danger_hover", ""},
	{Branding, "dangerMuted", "danger_muted", ""},
	{Branding, "faviconSvg", "favicon_svg", ""},
	{Branding, "fontBody", "font_body", ""},
	{Branding, "fontHeading", "font_heading", ""},
	{Branding, "footerText", "footer_text", ""},
	{Branding, "glassBlur", "glass_blur", ""},
	{Branding, "glassColor", "glass_color", ""},
	{Branding, "glassEnabled", "glass_enabled", ""},
	{Branding, "glassOpacity", "glass_opacity", ""},
	{Branding, "iconUrl", "icon_url", ""},
	{Branding, "imageUrl", "image_url", ""},
	{Branding, "infoHover", "info_hover", ""},
	{Branding, "infoMuted", "info_muted", ""},
	{Branding, "loginBgColor", "login_bg_color", ""},
	{Branding, "loginBgGradient", "login_bg_gradient", ""},
	{Branding, "loginBgImageUrl", "login_bg_image_url", ""},
	{Branding, "loginBgOverlay", "login_bg_overlay", ""},
	{Branding, "loginBgSize", "login_bg_size", ""},
	{Branding, "loginBgType", "login_bg_type", ""},
	{Branding, "loginPromoMode", "login_promo_mode", ""},
	{Branding, "loginSlides", "login_slides", ""},
	{Branding, "loginSubtitle", "login_subtitle", ""},
	{Branding, "loginTitle", "login_title", ""},
	{Branding, "logoDarkUrl", "logo_dark_url", ""},
	{Branding, "logoIcon", "logo_icon", ""},
	{Branding, "logoSvg", "logo_svg", ""},
	{Branding, "logoText", "logo_text", ""},
	{Branding, "logoTextAccent", "logo_text_accent", ""},
	{Branding, "logoType", "logo_type", ""},
	{Branding, "logoUrl", "logo_url", ""},
	{Branding, "mailLogoUrl", "mail_logo_url", ""},
	{Branding, "primaryHover", "primary_hover", ""},
	{Branding, "primaryMuted", "primary_muted", ""},
	{Branding, "promoMode", "promo_mode", ""},
	{Branding, "rdclientBgColor", "rdclient_bg_color", ""},
	{Branding, "rdclientBgGradient", "rdclient_bg_gradient", ""},
	{Branding, "rdclientBgImageUrl", "rdclient_bg_image_url", ""},
	{Branding, "rdclientBgOverlay", "rdclient_bg_overlay", ""},
	{Branding, "rdclientBgSize", "rdclient_bg_size", ""},
	{Branding, "rdclientBgType", "rdclient_bg_type", ""},
	{Branding, "removePictures", "remove_pictures", ""},
	{Branding, "showPoweredBy", "show_powered_by", ""},
	{Branding, "slideKey", "slide_key", ""},
	{Branding, "successHover", "success_hover", ""},
	{Branding, "successMuted", "success_muted", ""},
	{Branding, "surfaceElevated", "surface_elevated", ""},
	{Branding, "surfaceRaised", "surface_raised", ""},
	{Branding, "textMuted", "text_muted", ""},
	{Branding, "textPrimary", "text_primary", ""},
	{Branding, "textSecondary", "text_secondary", ""},
	{Branding, "themeMode", "theme_mode", ""},
	{Branding, "warningHover", "warning_hover", ""},
	{Branding, "warningMuted", "warning_muted", ""},
	{Backup, "restoreAddressBooks", "restore_address_books", ""},
	{Backup, "restoreBranding", "restore_branding", ""},
	{Backup, "restoreDatabase", "restore_database", ""},
	{Backup, "restoreEnv", "restore_env", ""},
	{Backup, "restoreFolders", "restore_folders", ""},
	{Backup, "restoreGoDb", "restore_go_db", ""},
	{Backup, "restoreGroups", "restore_groups", ""},
	{Backup, "restoreSecrets", "restore_secrets", ""},
	{Backup, "restoreSettings", "restore_settings", ""},
	{Backup, "restoreUploads", "restore_uploads", ""},
	{Backup, "restoreUsers", "restore_users", ""},
	{Backup, "destinationPath", "destination_path", ""},
	{Backup, "destinationType", "destination_type", ""},
	{Backup, "intervalHours", "interval_hours", ""},
	{Backup, "retentionCount", "retention_count", ""},
	{Backup, "timeOfDay", "time_of_day", ""},
	{Attestation, "badgeTitle", "badge_title", ""},
	{Attestation, "tierLabels", "tier_labels", ""},
	{Accessibility, "moreContrast", "more_contrast", ""},
	{Accessibility, "noSingleKeyShortcuts", "no_single_key_shortcuts", ""},
	{Accessibility, "pauseLiveUpdates", "pause_live_updates", ""},
	{Accessibility, "readableFont", "readable_font", ""},
	{Accessibility, "reduceMotion", "reduce_motion", ""},
	{Accessibility, "underlineLinks", "underline_links", ""},
	{Updates, "backupName", "backup_name", ""},
	{Updates, "createBackup", "create_backup", ""},
	{Updates, "remoteSHA", "remote_sha", ""},
	{StudioFlow, "authToken", "auth_token", ""},
	{StudioFlow, "bodyTemplate", "body_template", ""},
	{StudioFlow, "bufferSize", "buffer_size", ""},
	{StudioFlow, "commandType", "command_type", ""},
	{StudioFlow, "dataType", "data_type", ""},
	{StudioFlow, "deviceId", "device_id", ""},
	{StudioFlow, "fieldMapping", "field_mapping", ""},
	{StudioFlow, "fromPort", "from_port", ""},
	{StudioFlow, "jmesPath", "jmes_path", ""},
	{StudioFlow, "payloadTemplate", "payload_template", ""},
	{StudioFlow, "serialPort", "serial_port", ""},
	{StudioFlow, "slaveId", "slave_id", ""},
	{StudioFlow, "toPort", "to_port", ""},
	{StudioFlow, "unitId", "unit_id", ""},
	{StudioFlow, "valueField", "value_field", ""},
	{StudioFlow, "widgetId", "widget_id", ""},
	{SignIn, "clientFingerprint", "client_fingerprint", ""},
	{SignIn, "confirmPassword", "confirm_password", ""},
	{SignIn, "currentPassword", "current_password", ""},
	{SignIn, "newPassword", "new_password", ""},
	{SignIn, "recoveryCode", "recovery_code", ""},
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
