package encode

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/neodeskapp/neodesk/neodesk-server/console/integrations"
	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// withDetails is an audit entry whose details are d.
func withDetails(d string) integrations.Event {
	ev := auditEvent(integrations.AuditEntry, "role_changed", true, true, nil)
	a := ev.Data["audit"].(integrations.AuditData)
	a.Details = &d
	ev.Data["audit"] = a
	return ev
}

// The limit in bytes: a line one byte under it goes out whole, one byte
// more is cut back to just under it and marked.
func TestSizeAtTheLimit(t *testing.T) {
	base, err := Encode(withDetails("x"), input())
	if err != nil {
		t.Fatal(err)
	}
	n := catalogue.MaxLine - 1 - (len(base) - 1)
	whole := mustEncode(t, withDetails(strings.Repeat("x", n)), input())
	if len(whole) != catalogue.MaxLine-1 {
		t.Fatalf("line of %d bytes, want %d", len(whole), catalogue.MaxLine-1)
	}
	if v := leaves(t, whole); v["neodesk.event.truncated"] != nil {
		t.Fatal("a line under the limit is marked truncated")
	}
	cut := mustEncode(t, withDetails(strings.Repeat("x", n+1)), input())
	v := leaves(t, cut)
	if len(cut) != catalogue.MaxLine-1 || v["neodesk.event.truncated"] != "yes" {
		t.Fatalf("line of %d bytes, truncated %v", len(cut), v["neodesk.event.truncated"])
	}
	d := v["neodesk.audit.details"].(string)
	if !strings.HasSuffix(d, "…") || len(d) >= n {
		t.Fatalf("details of %d bytes, ending %q", len(d), d[len(d)-5:])
	}
	for _, p := range []string{"neodesk.audit.seq", "neodesk.audit.hash", "neodesk.audit.prev_hash", "neodesk.audit.action",
		"neodesk.actor.id", "neodesk.actor.name", "neodesk.actor.ip", "neodesk.target_user.id", "neodesk.event.time"} {
		if v[p] == nil {
			t.Errorf("%s did not survive", p)
		}
	}
}

// Multi-byte text is cut on a character boundary, also where escapes
// make the line longer than the text.
func TestSizeCutsOnACharacterBoundary(t *testing.T) {
	for _, unit := range []string{"€", "😀", "ä", `"`, "\\", "x\n", "é\"", "a\x01"} {
		for extra := 0; extra < 4; extra++ {
			d := strings.Repeat(unit, 70000/len(unit)) + strings.Repeat("x", extra)
			b := mustEncode(t, withDetails(d), input())
			if len(b) >= catalogue.MaxLine || len(b) < catalogue.MaxLine-8 {
				t.Errorf("%q+%d: line of %d bytes", unit, extra, len(b))
			}
			got := leaves(t, b)["neodesk.audit.details"].(string)
			if !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
				t.Errorf("%q+%d: details cut badly: %q", unit, extra, got[len(got)-8:])
			}
		}
	}
}

// What gives way first: the event's message before the alert's message;
// both before the custom fields; and ids, names and links never go.
func TestSizeOrderOfWhatGivesWay(t *testing.T) {
	ev := producerEvents()[integrations.WorkflowAlert]
	big := strings.Repeat("m", 40000)
	ev.Data["message"] = big // event.message and alert.message
	in := input()
	in.SendFields = true
	in.Fields = map[string]any{"customer": strings.Repeat("c", 5000)}
	v := leaves(t, mustEncode(t, ev, in))
	msg, _ := v["neodesk.event.message"].(string)
	if v["neodesk.alert.message"] != big || v["neodesk.device.fields.customer"] != nil && len(v["neodesk.device.fields.customer"].(string)) != 5000 {
		t.Fatalf("the alert's message or the custom field was cut while the event's message was left")
	}
	if !strings.HasSuffix(msg, "…") || len(msg) > 20000 {
		t.Fatalf("event message of %d bytes", len(msg))
	}

	// both messages too big: the event's message goes, the alert's is cut
	ev.Data["message"] = strings.Repeat("m", 70000)
	v = leaves(t, mustEncode(t, ev, in))
	if v["neodesk.event.message"] != nil {
		t.Errorf("event message survived next to a cut alert message")
	}
	if am := v["neodesk.alert.message"].(string); !strings.HasSuffix(am, "…") {
		t.Errorf("alert message not cut")
	}

	// a device with a huge custom field: the field gives way before the
	// device's name, which is never left out
	ev = producerEvents()[integrations.DeviceOnline]
	ev.Device.Name = strings.Repeat("n", 70000)
	in.Fields = map[string]any{"customer": strings.Repeat("c", 70000), "site": "Berlin"}
	v = leaves(t, mustEncode(t, ev, in))
	name, _ := v["neodesk.device.name"].(string)
	if v["neodesk.device.id"] != "123456789" || len(name) < keepIdentifying || v["neodesk.event.truncated"] != "yes" {
		t.Errorf("device id %v, name of %d bytes", v["neodesk.device.id"], len(name))
	}
	if v["neodesk.device.fields.customer"] != nil {
		t.Errorf("the custom field survived the device name's cut")
	}
	// every text that gives way goes before an identifying one is cut
	if v["neodesk.device.fields.site"] != nil || v["neodesk.event.subject"] != nil {
		t.Errorf("site %v and subject %v survived the device name's cut", v["neodesk.device.fields.site"], v["neodesk.event.subject"])
	}
	if v["neodesk.org.id"] != "3" || v["neodesk.link"] != deviceLink || v["neodesk.server.url"] != base {
		t.Errorf("an identifying field was cut: %v", v)
	}

	// a huge id can't be cut: the event is refused
	ev = producerEvents()[integrations.DeviceOnline]
	ev.ID = strings.Repeat("i", 70000)
	if _, err := Encode(ev, input()); !errors.Is(err, ErrRefused) {
		t.Errorf("huge id: %v", err)
	}
}
