package integrations

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/neodeskapp/neodesk/neodesk-server/console/httpx"
	"github.com/neodeskapp/neodesk/neodesk-server/console/store"
)

var wireAt = time.Date(2026, 12, 5, 23, 12, 13, 123000000, time.FixedZone("CET", 3600))

// captureSyslog listens for raw bytes, without interpreting a header or
// stripping any framing. Stream senders close after their last write.
func captureSyslog(t *testing.T, scheme string) (string, map[string]any, func() string) {
	t.Helper()
	settings := map[string]any{"hostname": "loghost", "app_name": "custom", "format": "cef"}
	if scheme == "udp" {
		l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return "udp://" + l.LocalAddr().String(), settings, func() string {
			_ = l.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 65536)
			n, err := l.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			return string(buf[:n])
		}
	}
	tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	var l net.Listener = tcp
	if scheme == "tls" {
		ca, cfg := testTLS(t, "siem.test")
		settings["ca_pem"], settings["tls_server_name"] = ca, "siem.test"
		l = tls.NewListener(l, cfg)
	}
	type result struct {
		b   []byte
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- result{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		got <- result{b: b, err: err}
	}()
	return scheme + "://" + l.Addr().String(), settings, func() string {
		select {
		case read := <-got:
			if read.err != nil {
				t.Fatal(read.err)
			}
			return string(read.b)
		case <-time.After(5 * time.Second):
			t.Fatal("no syslog stream received")
			return ""
		}
	}
}

func wireCEF() string {
	return fmt.Sprintf("CEF:0|NeoDesk|NeoDesk Server|-|device.online|Prüfung|3|rt=%d externalId=e1", wireAt.UnixMilli())
}

func TestSyslogWireSettings(t *testing.T) {
	s := &Service{o: Options{Guard: &Guard{AllowLoopback: true},
		ServerName: func() string { return "NeoDesk" }, BaseURL: func() string { return "" }, Version: func() string { return "" }}}
	ev := Event{ID: "e1", Type: DeviceOnline, Subject: "Prüfung", OccurredAt: httpx.TimeOf(wireAt)}
	for _, scheme := range []string{"tcp", "tls", "udp"} {
		for _, framing := range []string{"octet", "newline"} {
			for _, header := range []string{"rfc5424", "rfc3164"} {
				t.Run(scheme+"/"+framing+"/"+header, func(t *testing.T) {
					url, settings, read := captureSyslog(t, scheme)
					settings["framing"], settings["header"] = framing, header
					target := &Target{URL: url, Settings: settings}
					if a := (syslogPreset{}).Send(t.Context(), s, target, Opened{}, "d1", ev); !a.OK {
						t.Fatalf("send: %+v", a)
					}
					head := "<110>1 2026-12-05T22:12:13.123000Z loghost custom - device.online - "
					if header == "rfc3164" {
						head = "<110>Dec  5 22:12:13 loghost neodesk: "
					}
					want := head + wireCEF()
					if scheme != "udp" {
						if framing == "octet" {
							want = fmt.Sprintf("%d %s", len(want), want)
						} else {
							want += "\n"
						}
					}
					if got := read(); got != want {
						t.Errorf("wire bytes = %q, want %q", got, want)
					}
				})
			}
		}
	}
}

func TestSyslogNewlineBatch(t *testing.T) {
	each(t, func(t *testing.T, db *store.DB) {
		s := newService(t, db, &clock{t: wireAt}, &audit{})
		for _, format := range []string{"json", "cef"} {
			t.Run(format, func(t *testing.T) {
				url, settings, read := captureSyslog(t, "tcp")
				settings["header"], settings["framing"], settings["format"] = "rfc3164", "newline", format
				target := syslogTarget(t, s, url, settings, AlertRaised)
				sink := &syslogSink{s: s}
				ev := Event{ID: "e1", Type: AlertRaised, Subject: "Subject\r\nOther", OccurredAt: httpx.TimeOf(wireAt),
					Data: map[string]any{"message": "first\r\nsecond\nthird\u0085fourth"}}
				n, a := sink.DeliverBatch(t.Context(), target.ID, []*Delivery{{ID: "d1"}, {ID: "d2"}}, []Event{ev, ev})
				sink.drop(target.ID)
				if n != 2 || !a.OK {
					t.Fatalf("send: %d, %+v", n, a)
				}
				got := read()
				lines := strings.Split(got, "\n")
				if len(lines) != 3 || lines[2] != "" || strings.ContainsAny(got, "\r\u0085") {
					t.Fatalf("expected two complete LF-delimited messages, got %q", got)
				}
				const prefix = "<108>Dec  5 22:12:13 loghost neodesk: "
				for _, line := range lines[:2] {
					body, ok := strings.CutPrefix(line, prefix)
					if !ok {
						t.Fatalf("header in %q", line)
					}
					if format == "json" {
						var p Payload
						if err := json.Unmarshal([]byte(body), &p); err != nil || p.Event.Data["message"] != ev.Data["message"] {
							t.Errorf("message did not round-trip: %q, %v", body, err)
						}
					} else if !strings.Contains(body, `msg=first\r\nsecond\nthird\u0085fourth`) {
						t.Errorf("message not escaped: %q", body)
					}
				}
			})
		}
	})
}

func TestSyslogPreExistingTarget(t *testing.T) {
	each(t, func(t *testing.T, db *store.DB) {
		s := newService(t, db, &clock{t: wireAt}, &audit{})
		for _, scheme := range []string{"tcp", "tls", "udp"} {
			t.Run(scheme, func(t *testing.T) {
				url, settings, read := captureSyslog(t, scheme)
				delete(settings, "format") // The old JSON default was implicit.
				target := syslogTarget(t, s, url, settings, DeviceOnline)
				sink := &syslogSink{s: s}
				ev := Event{ID: "e1", Type: DeviceOnline, Subject: "Prüfung", OccurredAt: httpx.TimeOf(wireAt)}
				n, a := sink.DeliverBatch(t.Context(), target.ID, []*Delivery{{ID: "d1"}}, []Event{ev})
				sink.drop(target.ID)
				if n != 1 || !a.OK {
					t.Fatalf("send: %d, %+v", n, a)
				}
				msg := "<110>1 2026-12-05T22:12:13.123000Z loghost custom - device.online - " +
					`{"version":1,"delivery_id":"d1","event":{"id":"e1","type":"device.online","occurred_at":"2026-12-05T22:12:13.123Z","subject":"Prüfung"},"server":{"name":"NeoDesk","url":"https://console.example"}}`
				if scheme != "udp" {
					msg = fmt.Sprintf("%d %s", len(msg), msg)
				}
				if got := read(); got != msg {
					t.Errorf("legacy wire bytes = %q, want %q", got, msg)
				}
			})
		}
	})
}

func TestSyslogEventSeverity(t *testing.T) {
	cases := []struct {
		level string
		pri   int
		cef   string
	}{
		{"info", 110, "3"},
		{"warning", 108, "7"},
		{"critical", 106, "10"},
	}
	for _, ty := range []Type{AlertRaised, AlertAcknowledged, AlertSummary, WorkflowAlert} {
		for _, tt := range cases {
			t.Run(string(ty)+"/"+tt.level, func(t *testing.T) {
				data := map[string]any{"severity": tt.level}
				if ty == AlertSummary {
					// The summary producer stores severities on each item.
					data = map[string]any{"alerts": []map[string]any{{"severity": "info"}, {"severity": tt.level}}}
				}
				ev := Event{Type: ty, Data: data, OccurredAt: httpx.TimeOf(wireAt)}
				for _, format := range []string{"json", "cef"} {
					settings, err := syslogSettings(&Target{Settings: map[string]any{"format": format}})
					if err != nil {
						t.Fatal(err)
					}
					msg, err := syslogMessage(context.Background(), nil, nil, settings, "", ev)
					if err != nil {
						t.Fatal(err)
					}
					p := parse5424(t, string(msg))
					if p.pri != tt.pri {
						t.Errorf("%s PRI = %d, want %d", format, p.pri, tt.pri)
					}
					if format == "cef" && strings.Split(p.body, "|")[6] != tt.cef {
						t.Errorf("CEF severity = %q, want %q", p.body, tt.cef)
					}
				}
			})
		}
	}
}

func TestSyslogCEFEventDetails(t *testing.T) {
	cases := []struct {
		ty   Type
		data map[string]any
		want []string
	}{
		{AlertRaised, map[string]any{"rule_id": "4", "metric": "cpu", "message": "CPU=x|y\\z\r\nnext", "value": 93.5, "threshold": 90},
			[]string{`msg=CPU\=x|y\\z\r\nnext`, "cs1Label=ruleId cs1=4", "cs3Label=metric cs3=cpu", `"threshold":90`, `"value":93.5`}},
		{AlertAcknowledged, map[string]any{"alert_id": "9", "acknowledged_by": "alice", "message": "Still hot"},
			[]string{"cs2Label=alertId cs2=9", "suser=alice", "msg=Still hot"}},
		{AlertSummary, map[string]any{"count": 2, "text": "first\nsecond", "alerts": []map[string]any{{"alert_id": 1}, {"alert_id": 2}}},
			[]string{`msg=first\nsecond`, "cnt=2", `cs2Label=alerts cs2=[{"alert_id":1},{"alert_id":2}]`}},
		{TicketCommented, map[string]any{"id": "T42", "status": "open", "priority": "high", "assigned_to": "ops",
			"comment": map[string]any{"author": "sam", "body": "Found x=y\nSecond line", "internal": true}},
			[]string{"cs1Label=ticketId cs1=T42", "cs2Label=status cs2=open", "cs3Label=priority cs3=high", "duser=ops", "suser=sam", `msg=Found x\=y\nSecond line`}},
		{TicketCreated, map[string]any{"id": "T42", "description": "Broken", "category": "Printer"},
			[]string{"msg=Broken", "cs5Label=category cs5=Printer"}},
		{SessionStarted, map[string]any{"session_id": "S42", "from_id": "d2", "from_name": "station", "username": "tech", "transport": "relay"},
			[]string{"cs1Label=sessionId cs1=S42", "cs2Label=sourceDeviceId cs2=d2", "shost=station", "suser=tech", "cs3Label=transport cs3=relay"}},
		{SessionEnded, map[string]any{"session_id": "S42", "from_id": "d2", "username": "tech"},
			[]string{"cs1Label=sessionId cs1=S42", "cs2Label=sourceDeviceId cs2=d2", "suser=tech"}},
	}
	for _, tt := range cases {
		t.Run(string(tt.ty), func(t *testing.T) {
			ev := Event{Type: tt.ty, Subject: "A|B\\C", Data: tt.data, OccurredAt: httpx.TimeOf(wireAt)}
			line := cefLine(ev, "", 6)
			if !strings.Contains(line, `|A\|B\\C|`) || strings.ContainsAny(line, "\r\n") {
				t.Errorf("header or line breaks: %q", line)
			}
			for _, want := range tt.want {
				if !strings.Contains(line, want) {
					t.Errorf("missing %q in %q", want, line)
				}
			}
		})
	}
}
