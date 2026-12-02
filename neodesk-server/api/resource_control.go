package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/neodeskapp/neodesk/neodesk-server/audit"
	"github.com/neodeskapp/neodesk/neodesk-server/auth"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

// Resource control (issue #384): what a device may use. Each device can
// have rules of five kinds (USB storage, optical drives, monitors, disks
// and usage limits), and the server has a default for each kind that a
// device follows where it has no rule of its own. The console's Resource
// control page reads and saves them through these routes, and a device
// fetches its rules through the console's GET /api/nd/resource-policy,
// which calls GET /api/devices/{id}/resources.

// resourceKinds are the kinds of rule, in the order they are shown.
var resourceKinds = []string{"usb", "optical", "monitors", "disks", "quotas"}

func (s *Server) resourceControlRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/devices/{id}/resources", s.requirePermission(auth.PermServerConfig, s.scopedDevice(s.handleGetDeviceResources)))
	mux.HandleFunc("POST /api/devices/{id}/resources/{kind}", s.requirePermission(auth.PermServerConfig, s.scopedDevice(s.handleSetDeviceResource)))
	mux.HandleFunc("DELETE /api/devices/{id}/resources/{kind}", s.requirePermission(auth.PermServerConfig, s.scopedDevice(s.handleDeleteDeviceResource)))
	mux.HandleFunc("GET /api/org/default/resource-policy", s.requirePermission(auth.PermServerConfig, s.handleGetDefaultResources))
	mux.HandleFunc("PUT /api/org/default/resource-policy", s.requirePermission(auth.PermServerConfig, s.handleSetDefaultResources))
	mux.HandleFunc("GET /api/org/default/resource-policy/compliance", s.requirePermission(auth.PermServerConfig, s.handleResourceCompliance))
}

// The rules of each kind, with the values a missing field takes: those
// allow everything. A limit of 0 is no limit.
type usbRule struct {
	StoragePolicy string   `json:"storage_policy"`
	Whitelist     []string `json:"whitelist"`
	AuditLog      bool     `json:"audit_log"`
}

type opticalRule struct {
	Policy   string `json:"policy"`
	AuditLog bool   `json:"audit_log"`
}

type monitorsRule struct {
	MaxCount      int    `json:"max_count"`
	Resolution    string `json:"resolution"`
	Brightness    int    `json:"brightness"`
	PowerSchedule string `json:"power_schedule"`
}

type disksRule struct {
	Readonly           bool     `json:"readonly"`
	EncryptionRequired bool     `json:"encryption_required"`
	SmartMonitoring    bool     `json:"smart_monitoring"`
	HiddenPartitions   []string `json:"hidden_partitions"`
}

type quotasRule struct {
	CPULimit         int      `json:"cpu_limit"`
	RAMLimit         int      `json:"ram_limit"`
	BandwidthLimit   int      `json:"bandwidth_limit"`
	DiskQuota        int      `json:"disk_quota"`
	ProcessWhitelist []string `json:"process_whitelist"`
}

// defaultResourceRule is the rule of a kind that allows everything.
func defaultResourceRule(kind string) any {
	switch kind {
	case "usb":
		return &usbRule{StoragePolicy: "allowed", Whitelist: []string{}, AuditLog: true}
	case "optical":
		return &opticalRule{Policy: "allowed", AuditLog: true}
	case "monitors":
		return &monitorsRule{Resolution: "any", Brightness: 100}
	case "disks":
		return &disksRule{HiddenPartitions: []string{}}
	case "quotas":
		return &quotasRule{CPULimit: 100, RAMLimit: 100, ProcessWhitelist: []string{}}
	}
	return nil
}

const (
	maxResourceBody      = 64 * 1024
	maxResourceListItems = 256
)

var (
	usbDeviceID      = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
	powerScheduleRun = regexp.MustCompile(`^off:([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$`)
	monitorSizes     = []string{"any", "1920x1080", "2560x1440", "3840x2160"}
)

// resourceList trims each entry, drops empty ones and repeats, and
// refuses entries that are too long or hold control characters.
func resourceList(field string, list []string, maxLen int, check func(string) bool) ([]string, error) {
	out := []string{}
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" || slices.Contains(out, entry) {
			continue
		}
		if len(entry) > maxLen || strings.ContainsFunc(entry, unicode.IsControl) || (check != nil && !check(entry)) {
			return nil, fmt.Errorf("%s: %q is not a valid entry", field, entry)
		}
		out = append(out, entry)
	}
	if len(out) > maxResourceListItems {
		return nil, fmt.Errorf("%s: at most %d entries", field, maxResourceListItems)
	}
	return out, nil
}

func inRange(field string, n, lo, hi int) error {
	if n < lo || n > hi {
		return fmt.Errorf("%s must be from %d to %d", field, lo, hi)
	}
	return nil
}

// checkResourceRule validates a rule and brings it into its stored form.
func checkResourceRule(rule any) error {
	var err error
	switch r := rule.(type) {
	case *usbRule:
		if !slices.Contains([]string{"allowed", "blocked", "whitelist"}, r.StoragePolicy) {
			return errors.New("storage_policy must be allowed, blocked or whitelist")
		}
		for i := range r.Whitelist {
			r.Whitelist[i] = strings.ToLower(r.Whitelist[i])
		}
		r.Whitelist, err = resourceList("whitelist", r.Whitelist, 9, usbDeviceID.MatchString)
	case *opticalRule:
		if !slices.Contains([]string{"allowed", "blocked"}, r.Policy) {
			return errors.New("policy must be allowed or blocked")
		}
	case *monitorsRule:
		if !slices.Contains(monitorSizes, r.Resolution) {
			return errors.New("resolution must be one of " + strings.Join(monitorSizes, ", "))
		}
		// 0 is no limit, as the console shows it
		if r.Brightness == 0 {
			r.Brightness = 100
		}
		r.PowerSchedule = strings.TrimSpace(r.PowerSchedule)
		if err := inRange("max_count", r.MaxCount, 0, 16); err != nil {
			return err
		}
		if err := inRange("brightness", r.Brightness, 1, 100); err != nil {
			return err
		}
		if r.PowerSchedule != "" && !powerScheduleRun.MatchString(r.PowerSchedule) {
			return errors.New("power_schedule must be empty or off:HH:MM-HH:MM")
		}
	case *disksRule:
		r.HiddenPartitions, err = resourceList("hidden_partitions", r.HiddenPartitions, 255, nil)
	case *quotasRule:
		for _, limit := range []*int{&r.CPULimit, &r.RAMLimit} {
			if *limit == 0 {
				*limit = 100
			}
		}
		for _, c := range []struct {
			field  string
			n, max int
			lo     int
		}{
			{"cpu_limit", r.CPULimit, 100, 1}, {"ram_limit", r.RAMLimit, 100, 1},
			{"bandwidth_limit", r.BandwidthLimit, 100000, 0}, {"disk_quota", r.DiskQuota, 1 << 20, 0},
		} {
			if err := inRange(c.field, c.n, c.lo, c.max); err != nil {
				return err
			}
		}
		r.ProcessWhitelist, err = resourceList("process_whitelist", r.ProcessWhitelist, 260, nil)
	}
	return err
}

// parseResourceRule reads a rule of kind from raw JSON: an object with
// only the kind's fields, each of its type. Fields left out take the
// value that allows everything.
func parseResourceRule(kind string, raw []byte) (any, error) {
	rule := defaultResourceRule(kind)
	if rule == nil {
		return nil, fmt.Errorf("unknown kind of rule %q", kind)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("%s: the rule needs a JSON object", kind)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(rule); err != nil {
		var typeErr *json.UnmarshalTypeError
		switch {
		case errors.As(err, &typeErr):
			return nil, fmt.Errorf("%s: %s has the wrong type", kind, typeErr.Field)
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return nil, fmt.Errorf("%s: unknown field %s", kind, strings.TrimPrefix(err.Error(), "json: unknown field "))
		}
		return nil, fmt.Errorf("%s: the rule is not valid JSON", kind)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: the rule is not valid JSON", kind)
	}
	// The check also makes a list sent as null an empty one
	if err := checkResourceRule(rule); err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	return rule, nil
}

// resourceRuleJSON is the stored form of a checked rule.
func resourceRuleJSON(rule any) string {
	data, _ := json.Marshal(rule)
	return string(data)
}

// restricts reports whether a stored rule limits anything, that is,
// whether it differs from the rule that allows everything.
func restricts(p *db.ResourcePolicy) bool {
	rule, err := parseResourceRule(p.Kind, []byte(p.Settings))
	if err != nil {
		// A rule the server can't read is not one it lets go
		return true
	}
	allowAll := defaultResourceRule(p.Kind)
	_ = checkResourceRule(allowAll)
	return resourceRuleJSON(rule) != resourceRuleJSON(allowAll)
}

// resourceRules turns stored rules into kind -> rule object, and the
// latest change among them.
func resourceRules(list []*db.ResourcePolicy) (map[string]json.RawMessage, string) {
	out := map[string]json.RawMessage{}
	latest := ""
	for _, p := range list {
		if !slices.Contains(resourceKinds, p.Kind) || !json.Valid([]byte(p.Settings)) {
			continue
		}
		out[p.Kind] = json.RawMessage(p.Settings)
		if p.UpdatedAt > latest {
			latest = p.UpdatedAt
		}
	}
	return out, latest
}

// effectiveResources are the rules a device follows: its own, and the
// default's for each kind it has none of. sources says which for each
// kind.
func (s *Server) effectiveResources(deviceID string) (rules map[string]json.RawMessage, sources map[string]string, updated string, err error) {
	defaults, err := s.db.ResourcePolicies(db.ResourceScopeDefault, "")
	if err != nil {
		return nil, nil, "", err
	}
	own, err := s.db.ResourcePolicies(db.ResourceScopeDevice, deviceID)
	if err != nil {
		return nil, nil, "", err
	}
	rules, updated = resourceRules(defaults)
	sources = map[string]string{}
	for kind := range rules {
		sources[kind] = "default"
	}
	ownRules, ownUpdated := resourceRules(own)
	for kind, rule := range ownRules {
		rules[kind] = rule
		sources[kind] = "device"
	}
	if ownUpdated > updated {
		updated = ownUpdated
	}
	return rules, sources, updated, nil
}

// resourceDevice is the device of the path, or nil after a 404 for one
// the server doesn't know or deleted.
func (s *Server) resourceDevice(w http.ResponseWriter, r *http.Request) *db.Peer {
	id := strings.TrimSpace(r.PathValue("id"))
	p, err := s.db.GetPeer(id)
	if err != nil {
		writeInternalError(w, err, "load device for resource rules")
		return nil
	}
	if p == nil || p.SoftDeleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Device not found"})
		return nil
	}
	return p
}

// policyOrNull is the rules object, or null when there are none.
func policyOrNull(rules map[string]json.RawMessage) any {
	if len(rules) == 0 {
		return nil
	}
	return rules
}

// handleGetDeviceResources answers GET /api/devices/{id}/resources: the
// rules the device follows, {"device_id", "policy", "sources",
// "updated_at"}, with policy null when neither the device nor the
// default has any. 404 for a device the server doesn't know.
func (s *Server) handleGetDeviceResources(w http.ResponseWriter, r *http.Request) {
	p := s.resourceDevice(w, r)
	if p == nil {
		return
	}
	rules, sources, updated, err := s.effectiveResources(p.ID)
	if err != nil {
		writeInternalError(w, err, "load resource rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":  p.ID,
		"policy":     policyOrNull(rules),
		"sources":    sources,
		"updated_at": updated,
	})
}

// readResourceBody reads a request body of at most maxResourceBody bytes.
func readResourceBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxResourceBody))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "The request body is too large"})
		return nil, false
	}
	return raw, true
}

// handleSetDeviceResource answers POST /api/devices/{id}/resources/{kind}:
// the body is the device's rule of that kind, which replaces the one it
// had. 400 for a body that is no valid rule, 404 for an unknown kind or
// device.
func (s *Server) handleSetDeviceResource(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if !slices.Contains(resourceKinds, kind) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Unknown kind of rule"})
		return
	}
	p := s.resourceDevice(w, r)
	if p == nil {
		return
	}
	raw, ok := readResourceBody(w, r)
	if !ok {
		return
	}
	rule, err := parseResourceRule(kind, raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	settings := resourceRuleJSON(rule)
	if err := s.db.SaveResourcePolicy(&db.ResourcePolicy{
		Scope: db.ResourceScopeDevice, ScopeID: p.ID, Kind: kind, Settings: settings,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339), UpdatedBy: actorFromCtx(r),
	}); err != nil {
		writeInternalError(w, err, "save resource rule")
		return
	}
	if s.auditLog != nil {
		s.auditLog.Log(audit.ActionPeerUpdated, s.eventActor(r), p.ID, map[string]string{
			"action": "resource_policy_updated",
			"kind":   kind,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "device_id": p.ID, "kind": kind, "rule": json.RawMessage(settings)})
}

// handleDeleteDeviceResource answers DELETE
// /api/devices/{id}/resources/{kind}: the device's own rule of that kind
// goes, so the device follows the default's again. Answers the rules the
// device follows afterwards, as the GET does; a device without its own
// rule of the kind is answered the same, with nothing written to the
// audit log.
func (s *Server) handleDeleteDeviceResource(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if !slices.Contains(resourceKinds, kind) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "Unknown kind of rule"})
		return
	}
	p := s.resourceDevice(w, r)
	if p == nil {
		return
	}
	removed, err := s.db.DeleteResourcePolicy(db.ResourceScopeDevice, p.ID, kind)
	if err != nil {
		writeInternalError(w, err, "remove resource rule")
		return
	}
	if removed && s.auditLog != nil {
		s.auditLog.Log(audit.ActionPeerUpdated, s.eventActor(r), p.ID, map[string]string{
			"action": "resource_policy_removed",
			"kind":   kind,
		})
	}
	s.handleGetDeviceResources(w, r)
}

// handleGetDefaultResources answers GET /api/org/default/resource-policy:
// the default rules, {"policy", "updated_at"}, policy null when there are
// none.
func (s *Server) handleGetDefaultResources(w http.ResponseWriter, r *http.Request) {
	list, err := s.db.ResourcePolicies(db.ResourceScopeDefault, "")
	if err != nil {
		writeInternalError(w, err, "load default resource rules")
		return
	}
	rules, updated := resourceRules(list)
	writeJSON(w, http.StatusOK, map[string]any{"policy": policyOrNull(rules), "updated_at": updated})
}

// handleSetDefaultResources answers PUT /api/org/default/resource-policy:
// the body is the whole default, an object with a rule per kind; a kind
// left out or null has no default rule afterwards.
func (s *Server) handleSetDefaultResources(w http.ResponseWriter, r *http.Request) {
	raw, ok := readResourceBody(w, r)
	if !ok {
		return
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The request needs a JSON object with a rule per kind"})
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	by := actorFromCtx(r)
	var list []*db.ResourcePolicy
	var kinds []string
	for _, kind := range resourceKinds {
		value, ok := body[kind]
		if !ok || string(bytes.TrimSpace(value)) == "null" {
			continue
		}
		rule, err := parseResourceRule(kind, value)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		list = append(list, &db.ResourcePolicy{Kind: kind, Settings: resourceRuleJSON(rule), UpdatedAt: now, UpdatedBy: by})
		kinds = append(kinds, kind)
	}
	for key := range body {
		if !slices.Contains(resourceKinds, key) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Unknown kind of rule " + key})
			return
		}
	}
	if err := s.db.ReplaceResourcePolicies(db.ResourceScopeDefault, "", list); err != nil {
		writeInternalError(w, err, "save default resource rules")
		return
	}
	if s.auditLog != nil {
		s.auditLog.Log(audit.ActionConfigChanged, s.eventActor(r), "resource_policy", map[string]string{
			"action": "default_resource_policy_updated",
			"kinds":  strings.Join(kinds, ","),
		})
	}
	stored, _ := s.db.ResourcePolicies(db.ResourceScopeDefault, "")
	rules, updated := resourceRules(stored)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "policy": policyOrNull(rules), "updated_at": updated})
}

type resourceCategory struct {
	Enforced int `json:"enforced"`
	Total    int `json:"total"`
}

// handleResourceCompliance answers GET
// /api/org/default/resource-policy/compliance: of the devices the caller
// sees, how many have a rule that limits something (with_policy) and how
// many none (no_policy), and per kind how many have such a rule
// (enforced) of how many (total). Devices don't report yet whether they
// follow their rules, so compliant, non_compliant and compliance_rate are
// 0.
func (s *Server) handleResourceCompliance(w http.ResponseWriter, r *http.Request) {
	peers, err := s.db.ListPeers(false)
	if err != nil {
		writeInternalError(w, err, "list devices for resource compliance")
		return
	}
	peers, err = s.visiblePeers(r, peers)
	if err != nil {
		writeInternalError(w, err, "device scope for resource compliance")
		return
	}
	all, err := s.db.ListResourcePolicies()
	if err != nil {
		writeInternalError(w, err, "list resource rules")
		return
	}
	defaults := map[string]bool{}
	own := map[string]map[string]bool{}
	for _, p := range all {
		switch p.Scope {
		case db.ResourceScopeDefault:
			defaults[p.Kind] = restricts(p)
		case db.ResourceScopeDevice:
			if own[p.ScopeID] == nil {
				own[p.ScopeID] = map[string]bool{}
			}
			own[p.ScopeID][p.Kind] = restricts(p)
		}
	}
	categories := map[string]*resourceCategory{}
	for _, kind := range resourceKinds {
		categories[kind] = &resourceCategory{Total: len(peers)}
	}
	withPolicy := 0
	for _, p := range peers {
		limited := false
		for _, kind := range resourceKinds {
			on, ok := own[p.ID][kind]
			if !ok {
				on = defaults[kind]
			}
			if on {
				categories[kind].Enforced++
				limited = true
			}
		}
		if limited {
			withPolicy++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total_devices":   len(peers),
		"with_policy":     withPolicy,
		"no_policy":       len(peers) - withPolicy,
		"compliant":       0,
		"non_compliant":   0,
		"compliance_rate": 0,
		"categories":      categories,
	})
}
