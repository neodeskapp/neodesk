package integrations

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/devicefields"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

// fieldsSetup makes the organizations acme and globex, the device A in
// acme, B in both and N in none, and fields with values: customer and
// warranty_until of the server, price of the server but restricted, site
// of acme and floor of globex. N has a stored site from before it left
// acme.
func fieldsSetup(t *testing.T, db *store.DB, s *Service) {
	t.Helper()
	ctx := context.Background()
	mustExec(t, db, `INSERT INTO organizations (id, name, slug) VALUES ('acme', 'Acme', 'acme'), ('globex', 'Globex', 'globex')`)
	mustExec(t, db, `INSERT INTO org_devices (org_id, device_id) VALUES ('acme', 'A'), ('acme', 'B'), ('globex', 'B')`)
	fs := devicefields.New(db)
	s.o.Fields = func() *devicefields.Service { return fs }
	field := func(org, key, typ string, restricted bool) *devicefields.Field {
		f, err := fs.Create(ctx, devicefields.Input{OrgID: ptr(org), Key: ptr(key), Label: ptr(key), Type: ptr(typ), Restricted: ptr(restricted)})
		if err != nil {
			t.Fatalf("field %s: %v", key, err)
		}
		return f
	}
	customer := field("", "customer", "text", false)
	warranty := field("", "warranty_until", "date", false)
	price := field("", "price", "number", true)
	site := field("acme", "site", "text", false)
	floor := field("globex", "floor", "text", false)
	var sets []devicefields.Set
	set := func(f *devicefields.Field, device string, v any) {
		p, err := f.Parse(v)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, devicefields.Set{Field: f, DeviceID: device, Value: p})
	}
	set(customer, "A", "Acme")
	set(warranty, "A", "2027-01-31")
	set(price, "A", 4711)
	set(site, "A", "AcmeSiteBerlin")
	set(customer, "B", "Both")
	set(price, "B", 4712)
	set(site, "B", "AcmeSiteHamburg")
	set(floor, "B", "GlobexFloorNine")
	set(site, "N", "LeftAcmeSite")
	if _, err := fs.Write(ctx, sets, 1); err != nil {
		t.Fatal(err)
	}
}

// byDevice reads the payloads by their device's id.
func byDevice(t *testing.T, bodies [][]byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, b := range bodies {
		var p Payload
		if err := json.Unmarshal(b, &p); err != nil || p.Event.Device == nil {
			t.Fatalf("payload %s: %v", b, err)
		}
		out[p.Event.Device.ID] = string(b)
	}
	return out
}

func fieldsOf(t *testing.T, body string) map[string]any {
	t.Helper()
	var p struct {
		Event struct {
			Device map[string]json.RawMessage `json:"device"`
		} `json:"event"`
	}
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	raw, ok := p.Event.Device["fields"]
	if !ok {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// A webhook gets the device's field values; never a restricted one, an
// organization's only on that organization's devices, and a webhook of an
// organization never another organization's.
func TestWebhookPayloadCarriesTheDevicesFields(t *testing.T) {
	eachWithServer(t, func(t *testing.T, db *store.DB) {
		ctx := context.Background()
		s := newService(t, db, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		fieldsSetup(t, db, s)
		all, acme := newReceiver(t, 200), newReceiver(t, 200)
		webhook(t, s, all.srv.URL, DeviceOffline)
		if _, _, err := s.Create(ctx, Input{Kind: KindWebhook, Name: ptr("acme"), URL: ptr(acme.srv.URL), Events: &[]Type{DeviceOffline},
			ScopeType: ptr(ScopeOrganization), ScopeID: ptr("acme")}, "a"); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"A", "B", "N"} {
			s.Emit(ctx, Event{Type: DeviceOffline, Device: &Device{ID: id}})
		}
		step(s)
		if all.count() != 3 || acme.count() != 2 {
			t.Fatalf("all got %d, acme got %d", all.count(), acme.count())
		}
		got := byDevice(t, all.bodies)
		if f := fieldsOf(t, got["A"]); !reflect.DeepEqual(f, map[string]any{"customer": "Acme", "warranty_until": "2027-01-31", "site": "AcmeSiteBerlin"}) {
			t.Errorf("A carries %v", f)
		}
		if f := fieldsOf(t, got["B"]); !reflect.DeepEqual(f, map[string]any{"customer": "Both", "site": "AcmeSiteHamburg", "floor": "GlobexFloorNine"}) {
			t.Errorf("B carries %v", f)
		}
		// N has only a value of acme's field and isn't in acme: no fields
		if strings.Contains(got["N"], "LeftAcmeSite") || strings.Contains(got["N"], `"fields"`) {
			t.Errorf("N carries %s", got["N"])
		}
		for id, body := range got {
			if strings.Contains(body, "4711") || strings.Contains(body, "4712") || strings.Contains(body, `"price"`) {
				t.Errorf("the restricted price of %s left the server: %s", id, body)
			}
		}

		scoped := byDevice(t, acme.bodies)
		if f := fieldsOf(t, scoped["B"]); !reflect.DeepEqual(f, map[string]any{"customer": "Both", "site": "AcmeSiteHamburg"}) {
			t.Errorf("acme's webhook gets for B %v", f)
		}
		if strings.Contains(scoped["B"], "GlobexFloorNine") {
			t.Errorf("globex's field reached acme's webhook: %s", scoped["B"])
		}

		// the queue keeps no field values
		rows, err := db.Query(ctx, `SELECT body FROM integration_events`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var body string
			if err := rows.Scan(&body); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(body, "fields") {
				t.Errorf("stored event %s", body)
			}
		}
	})
}

// A syslog target with JSON gets the fields too, without restricted ones.
func TestSyslogJSONCarriesTheDevicesFields(t *testing.T) {
	eachWithServer(t, func(t *testing.T, db *store.DB) {
		s := newService(t, db, &clock{t: time.Unix(1_800_000_000, 0)}, &audit{})
		fieldsSetup(t, db, s)
		l := listenSyslog(t, "udp", nil, "")
		syslogTarget(t, s, "udp://"+l.addr, nil, DeviceOnline)
		s.Emit(context.Background(), Event{Type: DeviceOnline, Device: &Device{ID: "A"}})
		step(s)
		body := parse5424(t, l.wait(1)[0]).body
		if f := fieldsOf(t, body); !reflect.DeepEqual(f, map[string]any{"customer": "Acme", "warranty_until": "2027-01-31", "site": "AcmeSiteBerlin"}) {
			t.Errorf("the SIEM gets %v", f)
		}
		if strings.Contains(body, "4711") || strings.Contains(body, `"price"`) {
			t.Errorf("the restricted price left the server: %s", body)
		}
	})
}
