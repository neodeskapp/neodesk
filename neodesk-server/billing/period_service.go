package billing

import (
	"log"
	"strconv"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/db"
)

func (s *Service) nowUTC() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	if s.clock != nil {
		return s.clock.NowUTC()
	}
	return time.Now().UTC()
}

func (s *Service) billingLocation() *time.Location {
	tz := ""
	if s.clock != nil {
		tz = s.clock.BillingTimezone()
	}
	if tz == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		log.Printf("[billing] invalid BILLING_TIMEZONE %q: %v — using UTC", tz, err)
		return time.UTC
	}
	return loc
}

func (s *Service) billingTimezoneName() string {
	if s.clock != nil {
		if tz := s.clock.BillingTimezone(); tz != "" {
			return tz
		}
	}
	return "UTC"
}

// EnsureContractPeriod resets remaining_minutes at month start while keeping history
// in billing_period_totals. Limit edits only affect the current period pool.
func (s *Service) EnsureContractPeriod(contract *db.BillingContract) error {
	if contract == nil {
		return nil
	}
	loc := s.billingLocation()
	now := s.nowUTC()
	period := string(PeriodYMAt(now, loc))
	if contract.CurrentPeriodYM == period {
		return nil
	}

	pkg, _ := s.db.GetBillingPackage(contract.PackageID)
	limit := contract.RemainingMinutes
	if pkg != nil {
		limit = pkg.IncludedMinutes
	}

	// Snapshot prior month usage into history if we are rolling forward.
	if contract.CurrentPeriodYM != "" && contract.CurrentPeriodYM != period {
		includedUsed := 0
		if pkg != nil {
			includedUsed = pkg.IncludedMinutes - contract.RemainingMinutes
			if includedUsed < 0 {
				includedUsed = 0
			}
		}
		// Do not overwrite session-driven totals — only seed limit snapshot / fill gap.
		existing, _ := s.db.GetBillingPeriodTotal(contract.ID, contract.CurrentPeriodYM)
		if existing == nil {
			_ = s.db.UpsertBillingPeriodTotal(&db.BillingPeriodTotal{
				ContractID:            contract.ID,
				PackageID:             contract.PackageID,
				PeriodYM:              contract.CurrentPeriodYM,
				Timezone:              s.billingTimezoneName(),
				IncludedMinutesUsed:   includedUsed,
				IncludedLimitSnapshot: limit,
			})
		} else if existing.IncludedLimitSnapshot == 0 && limit > 0 {
			existing.IncludedLimitSnapshot = limit
			_ = s.db.UpsertBillingPeriodTotal(existing)
		}
	}

	contract.CurrentPeriodYM = period
	if pkg != nil {
		contract.RemainingMinutes = pkg.IncludedMinutes
	}
	return s.db.UpdateBillingContract(contract)
}

// applyUsageToPeriod adds a stretch of a session that began at from to the
// total of its billing month, in the session's currency.
func (s *Service) applyUsageToPeriod(contractID, packageID, currency string, from time.Time, includedUsed, overageMin int, amountOverageMinor int64, limitSnapshot int) {
	loc := s.billingLocation()
	period := string(PeriodYMAt(from, loc))
	_ = s.db.AddBillingPeriodUsage(contractID, packageID, period, s.billingTimezoneName(), currency, includedUsed, overageMin, amountOverageMinor, limitSnapshot)
}

// settleCrossingMonth splits active session usage at the billing-month boundary
// without interrupting the remote connection. Mutates a in place; syncs to the
// live map when the relay is still registered.
func (s *Service) settleCrossingMonth(a *activeSession) {
	if a == nil {
		return
	}
	loc := s.billingLocation()
	now := s.nowUTC()
	// Loop in case a session spans multiple month boundaries (rare / clock skew tests).
	for {
		boundary, ok := SplitAtMonthBoundary(a.StartedAt, now, loc)
		if !ok {
			break
		}

		rawSecs := int(boundary.Sub(a.StartedAt).Seconds())
		if rawSecs < 0 {
			rawSecs = 0
		}
		rules := s.rulesForContract(a.ContractID)
		unbilled := unbilledSeconds(s.sessionPauses(a.ID), a.StartedAt, boundary, now, rules)
		prior := 0
		if sess, err := s.db.GetBillingSession(a.ID); err == nil && sess != nil {
			prior = sess.BilledMinutes
		}
		roundMin := s.roundMinForContract(a.ContractID)
		billedMin, rule := billedMinutes(rawSecs-unbilled, roundMin, prior, 0, false, rules)
		s.recordRules(a.ID, unbilled, rule)
		includedUsed := min(billedMin, a.RemainingAtStart)
		overageMin := 0
		if billedMin > a.RemainingAtStart {
			overageMin = billedMin - a.RemainingAtStart
		}

		contract, err := s.db.GetBillingContract(a.ContractID)
		packageID := ""
		limitSnap := a.RemainingAtStart + includedUsed
		if err == nil && contract != nil {
			packageID = contract.PackageID
			if pkg, _ := s.db.GetBillingPackage(packageID); pkg != nil {
				limitSnap = pkg.IncludedMinutes
			}
			newRemaining := contract.RemainingMinutes - includedUsed
			if newRemaining < 0 {
				newRemaining = 0
			}
			contract.RemainingMinutes = newRemaining
			_ = s.db.UpdateBillingContract(contract)
			_ = s.EnsureContractPeriod(contract)
			contract, _ = s.db.GetBillingContract(a.ContractID)
		}

		var periodOverage int64
		if sess, err := s.db.GetBillingSession(a.ID); err == nil && sess != nil {
			periodOverage = addSessionUsage(sess, a, billedMin, includedUsed, overageMin)
			_ = s.db.UpdateBillingSession(sess)
		}
		s.applyUsageToPeriod(a.ContractID, packageID, a.Currency, a.StartedAt, includedUsed, overageMin, periodOverage, limitSnap)

		_ = s.db.InsertBillingLedgerEntry(&db.BillingSessionLedger{
			SessionID: a.ID,
			EventType: "month_boundary",
			Details:   string(PeriodYMAt(a.StartedAt, loc)) + "->" + string(PeriodYMAt(boundary, loc)),
		})

		a.StartedAt = boundary
		a.LastBilledMin = 0
		a.Phase = PhaseIncluded
		if contract != nil {
			a.RemainingAtStart = contract.RemainingMinutes
		} else {
			a.RemainingAtStart = 0
		}

		s.mu.Lock()
		if cur, ok := s.active[a.RelayUUID]; ok {
			cur.StartedAt = a.StartedAt
			cur.LastBilledMin = 0
			cur.RemainingAtStart = a.RemainingAtStart
			cur.Phase = PhaseIncluded
		}
		s.mu.Unlock()
	}
}

// recordRules notes in the ledger the idle seconds a stretch left out
// and the rule that changed its minutes.
func (s *Service) recordRules(sessionID string, unbilled int, rule string) {
	if unbilled > 0 {
		_ = s.db.InsertBillingLedgerEntry(&db.BillingSessionLedger{
			SessionID: sessionID, EventType: LedgerUnbilledIdle, Details: strconv.Itoa(unbilled),
		})
	}
	if rule != "" {
		_ = s.db.InsertBillingLedgerEntry(&db.BillingSessionLedger{SessionID: sessionID, EventType: LedgerRule, Details: rule})
	}
}

func (s *Service) roundMinForContract(contractID string) int {
	if contract, err := s.db.GetBillingContract(contractID); err == nil && contract != nil {
		if pkg, err := s.db.GetBillingPackage(contract.PackageID); err == nil && pkg != nil && pkg.RoundingMinutes > 0 {
			return pkg.RoundingMinutes
		}
	}
	return s.roundMin
}
