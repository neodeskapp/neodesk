package backup

import (
	"context"
	"slices"
	"testing"
)

// floatBillingDump is the billing part of a backup made before money was
// integer minor units: amounts and rates as floats, a contract with its
// own currency (PLN on an EUR package), a session in JPY and a month's
// total without a currency.
const floatBillingDump = `{"tables":{
	"billing_packages":[{"id":"p-eur","name":"Support","included_minutes":600,"rounding_minutes":10,"overage_rate":12.345,"currency":"eur","rules":"","created_at":"2026-11-01 08:00:00","updated_at":"2026-11-01 08:00:00"}],
	"billing_contracts":[
		{"id":"c-eur","target_type":"device","target_key":"100000001","package_id":"p-eur","status":"active","remaining_minutes":600,"overage_rate":null,"hourly_rate":19.99,"currency":"PLN","current_period_ym":"2026-11","created_at":"2026-11-01 08:00:00","updated_at":"2026-11-01 08:00:00"},
		{"id":"c-own","target_type":"device","target_key":"100000002","package_id":"p-eur","status":"active","remaining_minutes":600,"overage_rate":2.675,"hourly_rate":0,"currency":"EUR","current_period_ym":"2026-11","created_at":"2026-11-01 08:00:00","updated_at":"2026-11-01 08:00:00"}],
	"billing_sessions":[{"id":"s-jpy","org_id":"o","contract_id":"c-eur","operator_id":"op","device_id":"100000001","transport":"rustdesk","status":"closed","billing_phase":"overage","started_at":"2026-11-02 09:00:00","ended_at":"2026-11-02 10:00:00","raw_seconds":3600,"billed_minutes":60,"included_minutes_used":0,"overage_minutes":60,"amount_included":1.005,"amount_overage":50.5,"currency":"JPY","clock_offset_ms_at_start":0,"clock_synced_at_start":1,"created_at":"2026-11-02 09:00:00","updated_at":"2026-11-02 10:00:00"}],
	"billing_period_totals":[{"id":1,"contract_id":"c-own","package_id":"","period_ym":"2026-11","timezone":"UTC","included_minutes_used":0,"overage_minutes":60,"amount_overage":2.675,"included_limit_snapshot":600,"updated_at":"2026-11-02 10:00:00"}]
}}`

// A backup made before money was integer minor units comes back with its
// amounts and rates in minor units, each rounded half away from zero to
// its currency's digits, the codes in capitals: the restore writes into
// tables that have no float columns left, so nothing at the next start
// would convert them.
func TestRestoreOfFloatMoneyGivesMinorUnits(t *testing.T) {
	dialects(t, func(t *testing.T, dialect string) {
		in := newInstall(t, dialect)
		ctx := context.Background()
		archive, err := CreateTarGz([]Entry{
			{Name: "manifest.json", Data: []byte(`{"_format":"neodesk-full-backup","_version":1}`)},
			{Name: "console/data.json", Data: []byte(floatBillingDump)},
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		s := in.service(t, "3.7.0")
		res, err := s.RestoreFullBackup(ctx, archive, RestoreOptions{GoDB: true})
		if err != nil || !slices.Contains(res.Restored, "goserver-db") || len(res.Warnings) != 0 {
			t.Fatalf("restore: %+v %v", res, err)
		}
		for query, want := range map[string]string{
			`SELECT overage_rate_minor || ' ' || currency FROM billing_packages WHERE id = 'p-eur'`:                                   "1235 EUR",
			`SELECT hourly_rate_minor || ' ' || COALESCE(overage_rate_minor, -1) FROM billing_contracts WHERE id = 'c-eur'`:           "1999 -1",
			`SELECT hourly_rate_minor || ' ' || overage_rate_minor FROM billing_contracts WHERE id = 'c-own'`:                         "0 268",
			`SELECT amount_included_minor || ' ' || amount_overage_minor || ' ' || currency FROM billing_sessions WHERE id = 's-jpy'`: "1 51 JPY",
			`SELECT amount_overage_minor || ' ' || currency FROM billing_period_totals WHERE contract_id = 'c-own'`:                   "268 EUR",
		} {
			if got := names(t, in.db, query); !slices.Equal(got, []string{want}) {
				t.Errorf("%s\n got %q, want %q", query, got, want)
			}
		}
	})
}
