package wazuh

import (
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// A row a rule's cooldown held back says so: which rule, and how long
// after its last alert for the device and Wazuh rule. Before, such a row
// read "checked by the alert rules" like any other.
func TestAlertHeldBackByACooldownSaysSo(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll()
		af.raiser.hold = map[string]HeldBack{"5712": {RuleName: "Failed logins", AfterMS: 4_000}}
		af.idx.add(alertDoc(af.now.Add(time.Second), "master", "20.1", "101", 7, "5710"))
		af.idx.add(alertDoc(af.now.Add(2*time.Second), "master", "20.2", "102", 10, "5712"))
		if res := af.poll(); res.Handed != 2 {
			t.Fatalf("poll: %+v", res)
		}
		held := 0
		for _, row := range af.rows() {
			v := alertView(row, "")
			switch row.RuleID {
			case "5712":
				if v.HeldBack == nil || v.HeldBack.RuleName != "Failed logins" || v.HeldBack.AfterMS != 4_000 {
					t.Fatalf("held row: %+v", v.HeldBack)
				}
				held++
			default:
				if v.HeldBack != nil {
					t.Fatalf("a raised row says it was held back: %+v", v.HeldBack)
				}
			}
		}
		if held != 1 {
			t.Fatalf("%d held rows, want 1", held)
		}
	})
}

// A row a rule raised an alert from names that rule, not a cooldown.
func TestAlertRaisedByARuleSaysWhich(t *testing.T) {
	eachWithOrganizations(t, func(t *testing.T, db *store.DB) {
		af := newAlertFleet(t, db, ScopeServer, "")
		af.exec(`UPDATE wazuh_connections SET request_budget = 300 WHERE id = ?`, af.c.ID)
		af.switchOn(0)
		af.poll()
		af.raiser.hold = map[string]HeldBack{"5712": {RaisedBy: "Wazuh alert of level 12 or higher"}}
		af.idx.add(alertDoc(af.now.Add(time.Second), "master", "21.1", "101", 12, "5712"))
		if res := af.poll(); res.Handed != 1 {
			t.Fatalf("poll: %+v", res)
		}
		rows := af.rows()
		if len(rows) != 1 {
			t.Fatalf("%d rows", len(rows))
		}
		if v := alertView(rows[0], ""); v.RaisedBy != "Wazuh alert of level 12 or higher" || v.HeldBack != nil {
			t.Fatalf("raised row: by %q, held %+v", v.RaisedBy, v.HeldBack)
		}
	})
}
