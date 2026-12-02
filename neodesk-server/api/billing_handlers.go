package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/neodeskapp/neodesk/neodesk-server/billing"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/money"
)

// SetBillingService attaches the billing engine.
func (s *Server) SetBillingService(b *billing.Service) {
	s.billing = b
}

// GET /api/billing/packages
func (s *Server) handleListBillingPackages(w http.ResponseWriter, r *http.Request) {
	pkgs, err := s.db.ListBillingPackages()
	if err != nil {
		writeInternalError(w, err, "ListBillingPackages")
		return
	}
	if pkgs == nil {
		pkgs = []*db.BillingPackage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"packages": pkgs})
}

// POST /api/billing/packages
func (s *Server) handleCreateBillingPackage(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body db.BillingPackage
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if !moneyFieldsValid(w, raw) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name required"})
		return
	}
	if body.ID == "" {
		body.ID = uuid.New().String()
	}
	if body.Currency == "" {
		body.Currency = s.defaultCurrency()
	}
	if !packageMoneyValid(w, &body) {
		return
	}
	if body.RoundingMinutes <= 0 {
		body.RoundingMinutes = s.defaultRounding()
	}
	if !s.packageRulesValid(w, body.Rules) {
		return
	}
	if err := s.db.CreateBillingPackage(&body); err != nil {
		writeInternalError(w, err, "CreateBillingPackage")
		return
	}
	writeJSON(w, http.StatusCreated, body)
}

// PUT /api/billing/packages/{id}
func (s *Server) handleUpdateBillingPackage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body db.BillingPackage
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	body.ID = id
	if !moneyFieldsValid(w, raw) {
		return
	}
	old, _ := s.db.GetBillingPackage(id)
	// A body without "rules" keeps the package's rules
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) == nil && old != nil {
		if _, named := keys["rules"]; !named {
			body.Rules = old.Rules
		}
	}
	// A body without a currency keeps the package's
	if body.Currency == "" && old != nil {
		body.Currency = old.Currency
	}
	if body.Currency == "" {
		body.Currency = s.defaultCurrency()
	}
	if !packageMoneyValid(w, &body) {
		return
	}
	// The rates of the package's contracts and the amounts of their
	// sessions are in its currency
	if old != nil && body.Currency != old.Currency {
		if n, err := s.db.CountBillingContractsByPackage(id); err == nil && n > 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "package has assignments: its currency cannot change"})
			return
		}
	}
	if !s.packageRulesValid(w, body.Rules) {
		return
	}
	if err := s.db.UpdateBillingPackage(&body); err != nil {
		writeInternalError(w, err, "UpdateBillingPackage")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// DELETE /api/billing/packages/{id}
func (s *Server) handleDeleteBillingPackage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if n, err := s.db.CountBillingContractsByPackage(id); err == nil && n > 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "package has active assignments"})
		return
	}
	if err := s.db.DeleteBillingPackage(id); err != nil {
		writeInternalError(w, err, "DeleteBillingPackage")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

// GET /api/billing/contracts?target_type=&target_key=&org_id=&status=
func (s *Server) handleListBillingContracts(w http.ResponseWriter, r *http.Request) {
	filter := db.BillingContractFilter{
		TargetType: r.URL.Query().Get("target_type"),
		TargetKey:  r.URL.Query().Get("target_key"),
		OrgID:      r.URL.Query().Get("org_id"),
		Status:     r.URL.Query().Get("status"),
	}
	contracts, err := s.db.ListBillingContracts(filter)
	if err != nil {
		writeInternalError(w, err, "ListBillingContracts")
		return
	}
	if contracts == nil {
		contracts = []*db.BillingContract{}
	}
	for _, c := range contracts {
		c.FillLegacyOrgFields()
	}
	writeJSON(w, http.StatusOK, map[string]any{"contracts": contracts})
}

// POST /api/billing/contracts
func (s *Server) handleCreateBillingContract(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body db.BillingContract
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if !moneyFieldsValid(w, raw) {
		return
	}
	if err := billing.NormalizeContractTarget(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.PackageID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "package_id required"})
		return
	}
	if body.ID == "" {
		body.ID = uuid.New().String()
	}
	if body.Status == "" {
		body.Status = billing.ContractActive
	}
	pkg, err := s.db.GetBillingPackage(body.PackageID)
	if err != nil || pkg == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "package not found"})
		return
	}
	// A contract bills in its package's currency
	if code, _ := money.Normalize(body.Currency); code != "" && code != pkg.Currency {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "currency comes from the package: " + pkg.Currency})
		return
	}
	body.Currency = pkg.Currency
	if !contractRatesValid(w, body.HourlyRateMinor, body.OverageRateMinor) {
		return
	}
	if body.RemainingMinutes == 0 {
		body.RemainingMinutes = pkg.IncludedMinutes
	}
	if existing, _ := s.db.GetActiveBillingContract(body.TargetType, body.TargetKey); existing != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "assignment already exists for this target"})
		return
	}
	if err := s.db.CreateBillingContract(&body); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "unique") {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "assignment already exists for this target"})
			return
		}
		writeInternalError(w, err, "CreateBillingContract")
		return
	}
	body.FillLegacyOrgFields()
	writeJSON(w, http.StatusCreated, body)
}

// PUT /api/billing/contracts/{id}
func (s *Server) handleUpdateBillingContract(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, err := s.db.GetBillingContract(id)
	if err != nil {
		writeInternalError(w, err, "GetBillingContract")
		return
	}
	if existing == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "contract not found"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var patch map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(raw, &patch)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if !moneyFieldsValid(w, raw) {
		return
	}
	if raw, ok := patch["status"]; ok {
		var status string
		if err := json.Unmarshal(raw, &status); err == nil && status != "" {
			existing.Status = status
		}
	}
	if raw, ok := patch["remaining_minutes"]; ok {
		var mins int
		if err := json.Unmarshal(raw, &mins); err == nil {
			existing.RemainingMinutes = mins
		}
	}
	if raw, ok := patch["overage_rate_minor"]; ok {
		var rate *int64
		if err := json.Unmarshal(raw, &rate); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "overage_rate_minor must be an integer or null"})
			return
		}
		existing.OverageRateMinor = rate
	}
	if raw, ok := patch["hourly_rate_minor"]; ok {
		var rate int64
		if err := json.Unmarshal(raw, &rate); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "hourly_rate_minor must be an integer"})
			return
		}
		existing.HourlyRateMinor = rate
	}
	if !contractRatesValid(w, existing.HourlyRateMinor, existing.OverageRateMinor) {
		return
	}
	// A contract bills in its package's currency
	if raw, ok := patch["currency"]; ok {
		var cur string
		if err := json.Unmarshal(raw, &cur); err != nil || strings.ToUpper(strings.TrimSpace(cur)) != existing.Currency {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "currency comes from the package: " + existing.Currency})
			return
		}
	}
	if raw, ok := patch["valid_from"]; ok {
		var t *time.Time
		if err := json.Unmarshal(raw, &t); err == nil {
			existing.ValidFrom = t
		}
	}
	if raw, ok := patch["valid_until"]; ok {
		var t *time.Time
		if err := json.Unmarshal(raw, &t); err == nil {
			existing.ValidUntil = t
		}
	}
	if err := s.db.UpdateBillingContract(existing); err != nil {
		writeInternalError(w, err, "UpdateBillingContract")
		return
	}
	existing.FillLegacyOrgFields()
	writeJSON(w, http.StatusOK, existing)
}

// DELETE /api/billing/contracts/{id}
func (s *Server) handleDeleteBillingContract(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.db.DeleteBillingContract(id); err != nil {
		writeInternalError(w, err, "DeleteBillingContract")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

// GET /api/billing/stats
func (s *Server) handleBillingStats(w http.ResponseWriter, r *http.Request) {
	expiring, _ := s.db.CountBillingContractsExpiringWithin(30)
	active := 0
	if s.billing != nil {
		active = s.billing.ActiveSessionCount()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_sessions":        active,
		"contracts_expiring_30d": expiring,
	})
}

// GET /api/billing/sessions
func (s *Server) handleListBillingSessions(w http.ResponseWriter, r *http.Request) {
	filter := db.BillingSessionFilter{OrgID: r.URL.Query().Get("org_id"), Status: r.URL.Query().Get("status")}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			filter.Limit = n
		}
	}
	sessions, err := s.db.ListBillingSessions(filter)
	if err != nil {
		writeInternalError(w, err, "ListBillingSessions")
		return
	}
	if sessions == nil {
		sessions = []*db.BillingSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

// handleGetBillingSession answers one billing session with the device it
// belongs to: {"session": ..., "device": ...}. device is null when the
// device has no row or lies outside the caller's device scope.
// GET /api/billing/sessions/{id}
func (s *Server) handleGetBillingSession(w http.ResponseWriter, r *http.Request) {
	sess, err := s.db.GetBillingSession(strings.TrimSpace(r.PathValue("id")))
	if err != nil && strings.Contains(err.Error(), "no rows in result set") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "billing session not found"})
		return
	}
	if err != nil {
		writeInternalError(w, err, "GetBillingSession")
		return
	}
	var device *db.Peer
	if sess.DeviceID != "" {
		p, err := s.db.GetPeer(sess.DeviceID)
		if err != nil {
			writeInternalError(w, err, "GetPeer")
			return
		}
		if p != nil {
			visible, err := s.visiblePeerSet(r, []*db.Peer{p})
			if err != nil {
				writeInternalError(w, err, "device scope")
				return
			}
			if visible == nil || visible[p.ID] {
				device = p
			}
		}
	}
	out := map[string]any{"session": sess, "device": device}
	if s.billing != nil {
		out["breakdown"] = s.billing.Breakdown(sess)
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/billing/reports
func (s *Server) handleListBillingReports(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	reports, err := s.db.ListBillingWorkReports(r.URL.Query().Get("org_id"), limit)
	if err != nil {
		writeInternalError(w, err, "ListBillingWorkReports")
		return
	}
	if reports == nil {
		reports = []*db.BillingWorkReport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

// POST /api/billing/sessions/{id}/report
func (s *Server) handleSubmitBillingReport(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "billing not configured"})
		return
	}
	sessionID := r.PathValue("id")
	var body struct {
		Summary   string `json:"summary"`
		Category  string `json:"category"`
		TicketRef string `json:"ticket_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	operatorID := actorFromCtx(r)
	if operatorID == "" {
		operatorID = r.Header.Get("X-Operator-Id")
	}
	if operatorID == "" {
		operatorID = "operator"
	}
	if err := s.billing.SubmitWorkReport(sessionID, operatorID, body.Summary, body.Category, body.TicketRef); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

// GET /api/billing/check?device_id=
func (s *Server) handleBillingConnectionCheck(w http.ResponseWriter, r *http.Request) {
	deviceID := r.URL.Query().Get("device_id")
	if deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id required"})
		return
	}
	if s.billing == nil {
		writeJSON(w, http.StatusOK, billing.ConnectionCheckResult{Allowed: true})
		return
	}
	writeJSON(w, http.StatusOK, s.billing.CheckConnection(deviceID))
}

// GET /api/billing/sessions/pending?device_id=
func (s *Server) handleGetPendingBillingSession(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device_id required"})
		return
	}
	sessions, err := s.db.ListBillingSessions(db.BillingSessionFilter{
		DeviceID: deviceID,
		Status:   billing.StatusPendingReport,
		Limit:    1,
	})
	if err != nil {
		writeInternalError(w, err, "ListBillingSessions")
		return
	}
	if len(sessions) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"session": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sessions[0]})
}

// exportDevices reads device_ids of an export's query: the devices,
// separated by commas, whose rows the export holds. It is nil without the
// parameter, which keeps every row; an empty list keeps none. The console
// names the devices of a limited account's scope with it.
func exportDevices(r *http.Request) map[string]bool {
	values, named := r.URL.Query()["device_ids"]
	if !named {
		return nil
	}
	keep := map[string]bool{}
	for _, value := range values {
		for _, id := range strings.Split(value, ",") {
			if id = strings.TrimSpace(id); id != "" {
				keep[id] = true
			}
		}
	}
	return keep
}

// GET /api/billing/reports/export?format=csv|pdf&org_id=&device_ids=
func (s *Server) handleExportBillingReports(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "csv"
	}
	orgID := r.URL.Query().Get("org_id")
	reports, err := s.db.ListBillingWorkReports(orgID, 5000)
	if err != nil {
		writeInternalError(w, err, "ListBillingWorkReports")
		return
	}
	sessions, err := s.db.ListBillingSessions(db.BillingSessionFilter{OrgID: orgID, Limit: 5000})
	if err != nil {
		writeInternalError(w, err, "ListBillingSessions")
		return
	}
	sessMap := make(map[string]*db.BillingSession, len(sessions))
	for _, sess := range sessions {
		sessMap[sess.ID] = sess
	}
	rows := billing.BuildReportExportRows(reports, sessMap)
	if keep := exportDevices(r); keep != nil {
		kept := rows[:0]
		for _, row := range rows {
			if keep[row.DeviceID] {
				kept = append(kept, row)
			}
		}
		rows = kept
	}
	stamp := s.exportStamp()

	switch format {
	case "csv":
		data, err := billing.WriteReportsCSV(rows)
		if err != nil {
			writeInternalError(w, err, "WriteReportsCSV")
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="billing-reports-%s.csv"`, stamp))
		w.Write(data)
	case "pdf":
		data := billing.WriteReportsPDF(rows, "NeoDesk — Work Reports")
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="billing-reports-%s.pdf"`, stamp))
		w.Write(data)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be csv or pdf"})
	}
}

// GET /api/billing/sessions/export?format=csv&org_id=&device_ids=
func (s *Server) handleExportBillingSessions(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format != "csv" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "only csv supported"})
		return
	}
	orgID := r.URL.Query().Get("org_id")
	sessions, err := s.db.ListBillingSessions(db.BillingSessionFilter{OrgID: orgID, Limit: 5000})
	if err != nil {
		writeInternalError(w, err, "ListBillingSessions")
		return
	}
	keep := exportDevices(r)
	exportRows := make([]billing.SessionExportRow, 0, len(sessions))
	for _, sess := range sessions {
		if keep != nil && !keep[sess.DeviceID] {
			continue
		}
		exportRows = append(exportRows, billing.SessionExportRow{
			ID:                 sess.ID,
			OrgID:              sess.OrgID,
			DeviceID:           sess.DeviceID,
			OperatorID:         sess.OperatorID,
			Status:             sess.Status,
			BillingPhase:       sess.BillingPhase,
			BilledMinutes:      sess.BilledMinutes,
			AmountOverageMinor: sess.AmountOverageMinor,
			Currency:           sess.Currency,
			StartedAt:          sess.StartedAt,
			EndedAt:            sess.EndedAt,
		})
	}
	data, err := billing.WriteSessionsCSV(exportRows)
	if err != nil {
		writeInternalError(w, err, "WriteSessionsCSV")
		return
	}
	stamp := s.exportStamp()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="billing-sessions-%s.csv"`, stamp))
	w.Write(data)
}

// exportStamp is the day an export's file name carries: today in the
// billing time zone, where the billing months begin and end; in UTC when
// none is set or it does not load.
func (s *Server) exportStamp() string {
	loc := time.UTC
	if s.timeSync != nil {
		if tz := s.timeSync.BillingTimezone(); tz != "" {
			if l, err := time.LoadLocation(tz); err == nil {
				loc = l
			}
		}
	}
	return s.now().In(loc).Format("20060102")
}

// GET /api/billing/packages/{id}/preview?period=YYYY-MM
// Package month preview for commercialization PPM (company, devices, used/remaining/overage).
func (s *Server) handleBillingPackagePreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	pkg, err := s.db.GetBillingPackage(id)
	if err != nil || pkg == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "package not found"})
		return
	}

	period := strings.TrimSpace(r.URL.Query().Get("period"))
	tzName := "UTC"
	if s.timeSync != nil {
		if cfg := s.timeSync.GetConfig(); cfg.BillingTimezone != "" {
			tzName = cfg.BillingTimezone
		}
	}
	loc, err := time.LoadLocation(tzName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid billing time zone %q", tzName)})
		return
	}
	current := string(billing.PeriodYMAt(s.now(), loc))
	if period == "" {
		period = current
	}

	contracts, err := s.db.ListBillingContracts(db.BillingContractFilter{})
	if err != nil {
		writeInternalError(w, err, "ListBillingContracts")
		return
	}

	type groupInfo struct {
		GUID        string `json:"guid"`
		Name        string `json:"name"`
		OrgID       string `json:"org_id,omitempty"`
		OrgName     string `json:"org_name,omitempty"`
		DeviceCount int    `json:"device_count"`
		ContractID  string `json:"contract_id"`
		Remaining   int    `json:"remaining_minutes"`
		Status      string `json:"status"`
	}

	var groups []groupInfo
	var companyNames []string
	deviceSet := map[string]struct{}{}
	includedUsed := 0
	overageMin := 0
	var overage money.Totals
	limitSnapshot := pkg.IncludedMinutes
	isCurrent := period == current

	for _, c := range contracts {
		if c.PackageID != id {
			continue
		}
		pt, _ := s.db.GetBillingPeriodTotal(c.ID, period)
		if pt != nil {
			includedUsed += pt.IncludedMinutesUsed
			overageMin += pt.OverageMinutes
			overage.Add(pt.Currency, pt.AmountOverageMinor)
			if pt.IncludedLimitSnapshot > 0 {
				limitSnapshot = pt.IncludedLimitSnapshot
			}
		} else if isCurrent {
			used := pkg.IncludedMinutes - c.RemainingMinutes
			if used < 0 {
				used = 0
			}
			includedUsed += used
		}

		gi := groupInfo{
			GUID:       c.TargetKey,
			Name:       c.TargetName,
			ContractID: c.ID,
			Remaining:  c.RemainingMinutes,
			Status:     c.Status,
		}
		if c.TargetType == db.BillingTargetDeviceGroup {
			if g, _ := s.db.GetDeviceGroup(c.TargetKey); g != nil {
				gi.Name = g.Name
				gi.OrgID = g.TeamID
				if g.TeamID != "" {
					if org, _ := s.db.GetOrganization(g.TeamID); org != nil {
						gi.OrgName = org.Name
						companyNames = append(companyNames, org.Name)
					}
				}
				if lister, ok := s.db.(interface {
					ListDeviceGroupMemberPeerIDs(deviceGroupID int64) ([]string, error)
				}); ok {
					if members, err := lister.ListDeviceGroupMemberPeerIDs(g.ID); err == nil {
						gi.DeviceCount = len(members)
						for _, peer := range members {
							deviceSet[peer] = struct{}{}
						}
					}
				}
			}
		} else if c.TargetType == db.BillingTargetOrg {
			gi.OrgID = c.TargetKey
			gi.OrgName = c.TargetName
			if gi.OrgName != "" {
				companyNames = append(companyNames, gi.OrgName)
			}
		}
		groups = append(groups, gi)
	}

	periods, _ := s.db.ListBillingPeriodTotalsByPackage(id)
	periodList := make([]string, 0, len(periods)+1)
	seen := map[string]struct{}{}
	periodList = append(periodList, current)
	seen[current] = struct{}{}
	for _, p := range periods {
		if _, ok := seen[p.PeriodYM]; ok {
			continue
		}
		seen[p.PeriodYM] = struct{}{}
		periodList = append(periodList, p.PeriodYM)
	}

	remaining := limitSnapshot - includedUsed
	if remaining < 0 {
		remaining = 0
	}
	if isCurrent && len(groups) == 1 {
		remaining = groups[0].Remaining
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"package":               pkg,
		"period_ym":             period,
		"timezone":              tzName,
		"companies":             uniqueStrings(companyNames),
		"groups":                groups,
		"device_count":          len(deviceSet),
		"included_limit":        limitSnapshot,
		"included_minutes_used": includedUsed,
		"remaining_minutes":     remaining,
		"overage_minutes":       overageMin,
		"overage_totals":        overage.List(),
		"available_periods":     periodList,
	})
}

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// defaultCurrency is the currency a package gets when it names none: the
// one of the billing settings.
func (s *Server) defaultCurrency() string {
	if s.billing == nil {
		return money.DefaultCurrency
	}
	return s.billing.ServerRules().DefaultCurrency
}

// moneyFieldsValid answers 400 for a body that names money as a float:
// amounts and rates are integer minor units in fields ending in _minor.
func moneyFieldsValid(w http.ResponseWriter, raw []byte) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return true
	}
	for _, name := range []string{"overage_rate", "hourly_rate"} {
		if _, named := keys[name]; named {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": name + " is gone: send " + name + "_minor, an integer in minor units of the currency"})
			return false
		}
	}
	return true
}

// packageMoneyValid answers 400 for a package whose currency the ISO 4217
// table lacks or whose rate is negative; it writes the code in upper case.
func packageMoneyValid(w http.ResponseWriter, p *db.BillingPackage) bool {
	code, ok := money.Normalize(p.Currency)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("unknown currency %q: use an ISO 4217 code", p.Currency)})
		return false
	}
	p.Currency = code
	if p.OverageRateMinor < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "overage_rate_minor must not be negative"})
		return false
	}
	return true
}

// contractRatesValid answers 400 for a negative rate.
func contractRatesValid(w http.ResponseWriter, hourly int64, overage *int64) bool {
	if hourly < 0 || (overage != nil && *overage < 0) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rates must not be negative"})
		return false
	}
	return true
}

// defaultRounding is the rounding a package gets when it names none.
func (s *Server) defaultRounding() int {
	if s.billing == nil {
		return money.DefaultRoundingMinutes
	}
	return s.billing.ServerRules().DefaultRoundingMinutes
}

// packageRulesValid answers 400 when the rules a package sets are out of
// bounds.
func (s *Server) packageRulesValid(w http.ResponseWriter, o *db.BillingRuleOverrides) bool {
	server := billing.DefaultRules(money.DefaultRoundingMinutes, false)
	if s.billing != nil {
		server = s.billing.ServerRules()
	}
	if err := billing.ValidateOverrides(server, o); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return false
	}
	return true
}

// GET /api/billing/rules
func (s *Server) handleGetBillingRules(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "billing not enabled"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": s.billing.ServerRules()})
}

// PUT /api/billing/rules
func (s *Server) handleSetBillingRules(w http.ResponseWriter, r *http.Request) {
	if s.billing == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "billing not enabled"})
		return
	}
	// Rules the body leaves out keep their stored value
	rules := s.billing.ServerRules()
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&rules); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	rules.DefaultCurrency, _ = money.Normalize(rules.DefaultCurrency)
	if err := s.billing.SaveServerRules(rules); err != nil {
		if errors.Is(err, billing.ErrInvalidRules) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeInternalError(w, err, "SaveServerRules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

// POST /api/billing/activity: the client on a controlled device reports a
// stretch without remote input ("idle", after idle_seconds without it)
// or its end ("active", the stretch was idle_seconds long) on the
// connection of relay_uuid, the relay of its billable session. Public, like
// the audit posts: the device id and uuid have to match a known device.
func (s *Server) handleBillingActivity(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<14)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	hostID := truncStr(coerceStr(body["id"]), maxIDLen)
	if hostID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id is required"})
		return
	}
	state := coerceStr(body["state"])
	if state != "idle" && state != "active" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state must be idle or active"})
		return
	}
	secs, ok := body["idle_seconds"].(float64)
	if !ok || secs < 0 || secs > 7*24*3600 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "idle_seconds is required"})
		return
	}
	if !s.auditFromKnownDevice(w, hostID, body) {
		return
	}
	if s.billing == nil {
		writeJSON(w, http.StatusOK, map[string]any{"billed": false})
		return
	}
	billed, err := s.billing.RecordActivity(hostID, truncStr(coerceStr(body["peer_id"]), maxIDLen),
		truncStr(coerceStr(body["relay_uuid"]), 64), state, int(secs))
	if err != nil {
		writeInternalError(w, err, "RecordActivity")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"billed": billed})
}
