package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	eventsModule "github.com/neodeskapp/neodesk/neodesk-server/events"
)

// Validation limits and value sets mirror the Node.js RustDesk client API
// (web-nodejs/routes/rustdesk-api.routes.js) for behavioural parity.
const (
	maxIDLen       = 32
	maxHostnameLen = 256
	maxFilesPerOp  = 100
	// maxGUIDLen bounds a GUID in a path: strategy and device GUIDs are
	// 36-character UUIDs, which maxIDLen would cut
	maxGUIDLen = 64
)

var (
	connTypes = map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true}
	// alarmNames are the alarm types a device may report, by the names the
	// session.alarm event gives them (the client's AlarmAuditType); 3 to 5
	// are from older clients
	alarmNames = map[int]string{
		0: "ip_not_allowed", 1: "too_many_attempts", 2: "attempts_in_a_minute",
		3: "too_many_login_attempts", 4: "login_attempts_in_a_minute", 5: "login_attempts_in_an_hour",
		6: "ipv6_prefix_attempts", 7: "terminal_login_backoff", 8: "terminal_login_concurrency",
		9: "session_scope_violation",
	}
)

// truncStr cuts s to at most max characters, never inside a letter.
func truncStr(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

// coerceStr converts arbitrary JSON scalars (string or number) to a string,
// matching the Node.js `String(value)` coercion used for host_id/peer_id.
func coerceStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		// JSON numbers decode to float64; render without trailing ".0" for ints.
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

// queryLimitOffset parses limit/offset query params with sane defaults.
//
// SECURITY (audit M5, 2026-11-13): both values are clamped. An authenticated
// caller used to be able to ask for an unbounded number of audit rows.
func queryLimitOffset(r *http.Request) (int, int) {
	const (
		defaultLimit = 100
		maxLimit     = 500
		maxOffset    = 10000
	)
	limit := defaultLimit
	offset := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			offset = n
		}
	}
	if limit < 1 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	if offset > maxOffset {
		offset = maxOffset
	}
	return limit, offset
}

// ── Audit: Connections ────────────────────────────────────────────────

// auditFromKnownDevice takes a client's audit record only from a device
// the server has, named by host_id with the uuid it registered with
// (host_uuid or uuid); else it answers 404 "Unknown device".
func (s *Server) auditFromKnownDevice(w http.ResponseWriter, hostID string, body map[string]any) bool {
	known, err := s.knownClientDevice(hostID, body)
	if err != nil {
		writeInternalError(w, err, "GetPeer")
		return false
	}
	if !known {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Unknown device"})
		return false
	}
	return true
}

// clientConnFields fills in the fields of a connection record the way the
// NeoDesk and stock RustDesk clients post it: id, type and peer [id, name]
// stand for host_id, conn_type, peer_id and peer_name (the uuid they send
// is read by knownClientDevice). A field the body names itself is kept.
func clientConnFields(body map[string]any) map[string]any {
	if body == nil {
		body = map[string]any{}
	}
	fill := func(field, from string) {
		if coerceStr(body[field]) == "" && body[from] != nil {
			body[field] = body[from]
		}
	}
	fill("host_id", "id")
	if _, ok := body["conn_type"]; !ok && body["type"] != nil {
		body["conn_type"] = body["type"]
	}
	if peer, ok := body["peer"].([]any); ok {
		if len(peer) > 0 && coerceStr(body["peer_id"]) == "" {
			body["peer_id"] = peer[0]
		}
		if len(peer) > 1 && coerceStr(body["peer_name"]) == "" {
			body["peer_name"] = peer[1]
		}
	}
	return body
}

// handleAuditConnPost records a connection event reported by a RustDesk client.
// Public endpoint (no auth) — matches the Node.js behaviour.
func (s *Server) handleAuditConnPost(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	body = clientConnFields(body)
	hostID := truncStr(coerceStr(body["host_id"]), maxIDLen)
	if hostID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_id is required"})
		return
	}
	if !s.auditFromKnownDevice(w, hostID, body) {
		return
	}
	connType := 0
	if v, ok := body["conn_type"].(float64); ok {
		connType = int(v)
	}
	if !connTypes[connType] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid conn_type"})
		return
	}
	ip := truncStr(coerceStr(body["ip"]), 64)
	if ip == "" {
		ip = s.remoteIP(r)
	}
	rec := &db.AuditConnection{
		HostID:    hostID,
		HostUUID:  truncStr(coerceStr(body["host_uuid"]), maxIDLen),
		PeerID:    truncStr(coerceStr(body["peer_id"]), maxIDLen),
		PeerName:  truncStr(coerceStr(body["peer_name"]), maxHostnameLen),
		Action:    truncStr(defaultStr(coerceStr(body["action"]), "connect"), 32),
		ConnType:  connType,
		SessionID: truncStr(coerceStr(body["session_id"]), 64),
		IP:        ip,
		// what ties the record to its connection session
		ConnID:      truncStr(coerceStr(body["conn_id"]), 32),
		AuditRef:    truncStr(coerceStr(body["conn_audit_ref"]), 64),
		PrimaryAuth: intOf(body["primary_auth"]),
	}
	if err := s.db.InsertAuditConnection(rec); err != nil {
		writeInternalError(w, err, "InsertAuditConnection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// handleAuditConnGet returns connection audit records. Auth enforced by route wrapper.
func (s *Server) handleAuditConnGet(w http.ResponseWriter, r *http.Request) {
	limit, offset := queryLimitOffset(r)
	f := db.AuditFilter{
		HostID: r.URL.Query().Get("host_id"),
		PeerID: r.URL.Query().Get("peer_id"),
		Action: r.URL.Query().Get("action"),
		Limit:  limit,
		Offset: offset,
	}
	rows, err := s.db.ListAuditConnections(f)
	if err != nil {
		writeInternalError(w, err, "ListAuditConnections")
		return
	}
	total, err := s.db.CountAuditConnections(f)
	if err != nil {
		writeInternalError(w, err, "CountAuditConnections")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": emptyIfNilConn(rows), "total": total})
}

// ── Audit: File Transfers ─────────────────────────────────────────────

// handleAuditFilePost records a file-transfer event. Public endpoint.
func (s *Server) handleAuditFilePost(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	body = clientFileFields(body)
	hostID := truncStr(coerceStr(body["host_id"]), maxIDLen)
	if hostID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_id is required"})
		return
	}
	if !s.auditFromKnownDevice(w, hostID, body) {
		return
	}
	direction := 0
	if v, ok := body["direction"].(float64); ok {
		direction = int(v)
	}
	if direction != 0 && direction != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid direction"})
		return
	}
	isFile := 1
	switch v := body["is_file"].(type) {
	case float64:
		isFile = int(v)
	case bool:
		if !v {
			isFile = 0
		}
	}
	numFiles := 0
	if v, ok := body["num_files"].(float64); ok {
		numFiles = int(v)
	}
	if numFiles < 0 || numFiles > 10000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid num_files"})
		return
	}
	filesJSON := "[]"
	if arr, ok := body["files"].([]any); ok {
		if len(arr) > maxFilesPerOp {
			arr = arr[:maxFilesPerOp]
		}
		if b, err := json.Marshal(arr); err == nil {
			filesJSON = string(b)
		}
	}
	ip := truncStr(coerceStr(body["ip"]), 64)
	if ip == "" {
		ip = s.remoteIP(r)
	}
	rec := &db.AuditFile{
		HostID:    hostID,
		HostUUID:  truncStr(coerceStr(body["host_uuid"]), maxIDLen),
		PeerID:    truncStr(coerceStr(body["peer_id"]), maxIDLen),
		Direction: direction,
		Path:      truncStr(coerceStr(body["path"]), 1024),
		IsFile:    isFile,
		NumFiles:  numFiles,
		FilesJSON: filesJSON,
		IP:        ip,
		PeerName:  truncStr(coerceStr(body["peer_name"]), maxHostnameLen),
	}
	if err := s.db.InsertAuditFile(rec); err != nil {
		writeInternalError(w, err, "InsertAuditFile")
		return
	}
	s.publishFileTransfer(rec, body["files"])
	writeJSON(w, http.StatusOK, map[string]any{})
}

// clientFileFields fills in the fields of a file transfer record the way
// the NeoDesk and stock RustDesk clients post it (post_file_audit): id
// for host_id, type for direction, and info, a JSON text with ip, name
// (the controller's), num and files as [name, size] pairs. A field the
// body names itself is kept.
func clientFileFields(body map[string]any) map[string]any {
	if body == nil {
		body = map[string]any{}
	}
	if coerceStr(body["host_id"]) == "" && body["id"] != nil {
		body["host_id"] = body["id"]
	}
	if _, ok := body["direction"]; !ok && body["type"] != nil {
		body["direction"] = body["type"]
	}
	text, ok := body["info"].(string)
	if !ok {
		return body
	}
	var info struct {
		IP    string  `json:"ip"`
		Name  string  `json:"name"`
		Num   *int    `json:"num"`
		Files [][]any `json:"files"`
	}
	if json.Unmarshal([]byte(text), &info) != nil {
		return body
	}
	if coerceStr(body["ip"]) == "" && info.IP != "" {
		body["ip"] = info.IP
	}
	if coerceStr(body["peer_name"]) == "" && info.Name != "" {
		body["peer_name"] = info.Name
	}
	if _, ok := body["num_files"]; !ok && info.Num != nil {
		body["num_files"] = float64(*info.Num)
	}
	if _, ok := body["files"]; !ok && info.Files != nil {
		files := make([]any, 0, len(info.Files))
		for _, f := range info.Files {
			entry := map[string]any{"name": "", "size": float64(0)}
			if len(f) > 0 {
				entry["name"] = coerceStr(f[0])
			}
			if len(f) > 1 {
				if size, ok := f[1].(float64); ok && size > 0 {
					entry["size"] = size
				}
			}
			files = append(files, entry)
		}
		body["files"] = files
	}
	return body
}

// publishFileTransfer tells the bus about a stored file transfer: the
// largest file the report names, how many, their size together and
// where, no more than the record holds.
func (s *Server) publishFileTransfer(rec *db.AuditFile, files any) {
	if s.eventBus == nil {
		return
	}
	largest, total := "", int64(0)
	var most float64 = -1
	list, _ := files.([]any)
	if len(list) > maxFilesPerOp {
		list = list[:maxFilesPerOp]
	}
	for _, f := range list {
		name, size := "", 0.0
		switch x := f.(type) {
		case map[string]any:
			name = coerceStr(x["name"])
			size, _ = x["size"].(float64)
		case string:
			name = x
		}
		if size > 0 {
			total += int64(size)
		}
		if size > most {
			largest, most = name, size
		}
	}
	direction := "from_device"
	if rec.Direction == 1 {
		direction = "to_device"
	}
	s.eventBus.Publish(eventsModule.Event{Type: eventsModule.EventFileTransfer, Data: map[string]string{
		"host_id": rec.HostID, "peer_id": rec.PeerID, "peer_name": rec.PeerName, "ip": rec.IP,
		"direction": direction, "path": rec.Path, "file_name": truncStr(largest, 1024),
		"file_count": strconv.Itoa(rec.NumFiles), "size": strconv.FormatInt(total, 10),
	}})
}

// handleAuditFileGet returns file-transfer audit records. Auth enforced by route wrapper.
func (s *Server) handleAuditFileGet(w http.ResponseWriter, r *http.Request) {
	limit, offset := queryLimitOffset(r)
	f := db.AuditFilter{
		HostID: r.URL.Query().Get("host_id"),
		PeerID: r.URL.Query().Get("peer_id"),
		Limit:  limit,
		Offset: offset,
	}
	rows, err := s.db.ListAuditFiles(f)
	if err != nil {
		writeInternalError(w, err, "ListAuditFiles")
		return
	}
	total, err := s.db.CountAuditFiles(f)
	if err != nil {
		writeInternalError(w, err, "CountAuditFiles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": emptyIfNilFile(rows), "total": total})
}

// ── Audit: Security Alarms ────────────────────────────────────────────

// handleAuditAlarmPost records a security alarm. Public endpoint.
func (s *Server) handleAuditAlarmPost(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	body = clientAlarmFields(body)
	alarmType := 0
	if v, ok := body["alarm_type"].(float64); ok {
		alarmType = int(v)
	}
	if _, ok := alarmNames[alarmType]; !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid alarm_type"})
		return
	}
	if !s.auditFromKnownDevice(w, truncStr(coerceStr(body["host_id"]), maxIDLen), body) {
		return
	}
	details := "{}"
	if raw, ok := body["details"]; ok && raw != nil {
		switch t := raw.(type) {
		case string:
			if t != "" {
				details = t
			}
		default:
			if b, err := json.Marshal(t); err == nil {
				details = string(b)
			}
		}
	}
	ip := truncStr(coerceStr(body["ip"]), 64)
	if ip == "" {
		ip = s.remoteIP(r)
	}
	rec := &db.AuditAlarm{
		AlarmType: alarmType,
		AlarmName: truncStr(coerceStr(body["alarm_name"]), 64),
		HostID:    truncStr(coerceStr(body["host_id"]), maxIDLen),
		PeerID:    truncStr(coerceStr(body["peer_id"]), maxIDLen),
		IP:        ip,
		Details:   truncStr(details, 4096),
	}
	if err := s.db.InsertAuditAlarm(rec); err != nil {
		writeInternalError(w, err, "InsertAuditAlarm")
		return
	}
	if s.eventBus != nil {
		s.eventBus.Publish(eventsModule.Event{Type: eventsModule.EventSessionAlarm, Data: map[string]string{
			"host_id": rec.HostID, "peer_id": rec.PeerID, "ip": alarmAddress(rec.Details),
			"alarm": alarmNames[alarmType], "alarm_type": strconv.Itoa(alarmType), "details": truncStr(rec.Details, 1024),
		}})
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// clientAlarmFields fills in the fields of an alarm the way the NeoDesk
// and stock RustDesk clients post it (post_alarm_audit): id for host_id,
// typ for alarm_type and info for details. A field the body names itself
// is kept.
func clientAlarmFields(body map[string]any) map[string]any {
	if body == nil {
		body = map[string]any{}
	}
	if coerceStr(body["host_id"]) == "" && body["id"] != nil {
		body["host_id"] = body["id"]
	}
	if _, ok := body["alarm_type"]; !ok && body["typ"] != nil {
		body["alarm_type"] = body["typ"]
	}
	if _, ok := body["details"]; !ok && body["info"] != nil {
		body["details"] = body["info"]
	}
	return body
}

// alarmAddress is the address an alarm's details name ("ip"), the one the
// device refused; "" when they name none.
func alarmAddress(details string) string {
	var d struct {
		IP any `json:"ip"`
	}
	if json.Unmarshal([]byte(details), &d) != nil {
		return ""
	}
	return truncStr(coerceStr(d.IP), 64)
}

// handleAuditAlarmGet returns alarm audit records. Auth enforced by route wrapper.
func (s *Server) handleAuditAlarmGet(w http.ResponseWriter, r *http.Request) {
	limit, offset := queryLimitOffset(r)
	f := db.AuditFilter{
		HostID: r.URL.Query().Get("host_id"),
		Limit:  limit,
		Offset: offset,
	}
	if v := r.URL.Query().Get("alarm_type"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			f.AlarmType = &n
		}
	}
	rows, err := s.db.ListAuditAlarms(f)
	if err != nil {
		writeInternalError(w, err, "ListAuditAlarms")
		return
	}
	total, err := s.db.CountAuditAlarms(f)
	if err != nil {
		writeInternalError(w, err, "CountAuditAlarms")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": emptyIfNilAlarm(rows), "total": total})
}

// ── Server / Peer Keys ────────────────────────────────────────────────

// handleServerKey returns the Rendezvous Server Ed25519 public key (base64).
// Public — the key is safe to expose and clients use it to verify peer identity.
func (s *Server) handleServerKey(w http.ResponseWriter, r *http.Request) {
	key := ""
	if s.keyPair != nil && len(s.keyPair.PublicKey) == 32 {
		key = s.keyPair.PublicKeyBase64()
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": key})
}

// handleServerKeyFingerprint returns the SHA-256 fingerprint of the RS public key.
func (s *Server) handleServerKeyFingerprint(w http.ResponseWriter, r *http.Request) {
	resp := map[string]string{"fingerprint": "", "algorithm": "SHA-256"}
	if s.keyPair != nil && len(s.keyPair.PublicKey) == 32 {
		sum := sha256.Sum256(s.keyPair.PublicKey)
		parts := make([]string, len(sum))
		for i, b := range sum {
			parts[i] = fmt.Sprintf("%02X", b)
		}
		resp["fingerprint"] = strings.Join(parts, ":")
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePeerKey returns a peer's public key (base64). Auth enforced by route wrapper.
func (s *Server) handlePeerKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	resp := map[string]string{"id": id, "pk": ""}
	if auth.IsProRole(getRoleFromCtx(r)) {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	peer, err := s.db.GetPeer(id)
	if err != nil {
		writeInternalError(w, err, "GetPeer")
		return
	}
	if peer != nil && len(peer.PK) > 0 {
		resp["pk"] = base64.StdEncoding.EncodeToString(peer.PK)
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── Helpers for empty-slice JSON ([] instead of null) ─────────────────

func emptyIfNilConn(v []*db.AuditConnection) []*db.AuditConnection {
	if v == nil {
		return []*db.AuditConnection{}
	}
	return v
}

func emptyIfNilFile(v []*db.AuditFile) []*db.AuditFile {
	if v == nil {
		return []*db.AuditFile{}
	}
	return v
}

func emptyIfNilAlarm(v []*db.AuditAlarm) []*db.AuditAlarm {
	if v == nil {
		return []*db.AuditAlarm{}
	}
	return v
}

// defaultStr returns def when s is empty.
func defaultStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// intOf is a JSON number that is a whole number as an int, 0 for anything
// else.
func intOf(v any) int {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) || f < -1<<31 || f > 1<<31-1 {
		return 0
	}
	return int(f)
}
