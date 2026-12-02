package billing

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWriteReportsCSV(t *testing.T) {
	data, err := WriteReportsCSV([]ReportExportRow{{
		SessionID: "s1", DeviceID: "dev", Summary: "Fixed issue", BilledMin: 75,
		AmountMinor: 123450, Currency: "EUR", CreatedAt: time.Date(2026, 12, 2, 14, 3, 5, 123456789, time.FixedZone("CET", 3600)),
	}, {
		SessionID: "s2", AmountMinor: 1235, Currency: "JPY", CreatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "\xef\xbb\xbfsession_id,") || !strings.Contains(string(data), "\r\n") {
		t.Fatalf("not a CSV with a byte order mark and CRLF: %q", data)
	}
	rows := readCSV(t, data)
	if len(rows) != 3 {
		t.Fatalf("%d lines, want 3: %q", len(rows), rows)
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	for i, want := range []struct{ minutes, amount, currency, at string }{
		{"75", "1234.50", "EUR", "2026-12-02T13:03:05.123Z"},
		{"0", "1235", "JPY", "2026-12-02T00:00:00.000Z"},
	} {
		row := rows[i+1]
		if row[col["billed_minutes"]] != want.minutes || row[col["amount"]] != want.amount || row[col["currency"]] != want.currency {
			t.Errorf("row %d = %q, want %s minutes, %s %s", i+1, row, want.minutes, want.amount, want.currency)
		}
		at, err := time.Parse(time.RFC3339Nano, row[col["created_at"]])
		if err != nil || row[col["created_at"]] != want.at || at.Location() != time.UTC {
			t.Errorf("row %d created_at = %q, want %q", i+1, row[col["created_at"]], want.at)
		}
	}
}

// readCSV parses an export as a spreadsheet would: the byte order mark
// stripped, then encoding/csv.
func readCSV(t *testing.T, data []byte) [][]string {
	t.Helper()
	text, ok := strings.CutPrefix(string(data), "\xef\xbb\xbf")
	if !ok {
		t.Fatalf("no byte order mark: %q", data)
	}
	records, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	if err != nil {
		t.Fatalf("read csv: %v", err)
	}
	return records
}

func TestReportsCSVKeepsFormulasAsText(t *testing.T) {
	data, err := WriteReportsCSV([]ReportExportRow{{
		SessionID: "s1", DeviceID: "dev", OrgID: "org", OperatorID: "@op",
		Summary: `=HYPERLINK("http://x","y")`, Category: "+cmd", TicketRef: "-1+2",
		AmountMinor: -500, Currency: "EUR", CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}, {
		SessionID: "s2", Summary: "\tcalc", Category: "\rx", TicketRef: "T-1 = done",
		CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}})
	if err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, data)
	want := [][]string{
		{"s1", "dev", "org", "'@op", `'=HYPERLINK("http://x","y")`, "'+cmd", "'-1+2", "0", "-5.00", "EUR", "2026-01-02T03:04:05.000Z"},
		// CRLF line ends: a lone carriage return in a cell is dropped
		{"s2", "", "", "", "'\tcalc", "'x", "T-1 = done", "0", "0.00", "", "2026-01-02T03:04:05.000Z"},
	}
	for i, w := range want {
		got := rows[i+1]
		if strings.Join(got, "|") != strings.Join(w, "|") {
			t.Errorf("row %d = %q, want %q", i+1, got, w)
		}
	}
}

func TestSessionsCSVKeepsFormulasAsText(t *testing.T) {
	ended := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	data, err := WriteSessionsCSV([]SessionExportRow{{
		ID: "=1+1", OrgID: "+org", DeviceID: "-dev", OperatorID: "@op", Status: "ended",
		BillingPhase: "overage", BilledMinutes: 3, AmountOverageMinor: -150, Currency: "EUR",
		StartedAt: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC), EndedAt: &ended,
	}})
	if err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, data)
	want := []string{"'=1+1", "'+org", "'-dev", "'@op", "ended", "overage", "3", "-1.50", "EUR", "2026-01-02T03:00:00.000Z", "2026-01-02T04:00:00.000Z"}
	if strings.Join(rows[1], "|") != strings.Join(want, "|") {
		t.Errorf("row = %q, want %q", rows[1], want)
	}
}

func TestSimpleTextPDF(t *testing.T) {
	pdf := simpleTextPDF([]string{"NeoDesk billing report", "Line 2"})
	if len(pdf) < 100 || pdf[0] != '%' {
		t.Fatal("invalid pdf header")
	}
}

func TestEscapePDFString(t *testing.T) {
	got := escapePDFString(`test (parens) and \ backslash`)
	if got == "" {
		t.Fatal("empty")
	}
}

func TestReportsPDFHoldsEveryReport(t *testing.T) {
	var rows []ReportExportRow
	for i := 1; i <= 30; i++ {
		rows = append(rows, ReportExportRow{
			SessionID: fmt.Sprintf("session-%02d", i), DeviceID: "dev", Summary: "Fixed it",
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		})
	}
	pdf := string(WriteReportsPDF(rows, "Work reports"))
	for _, r := range rows {
		if !strings.Contains(pdf, "Session: "+r.SessionID+")") {
			t.Fatalf("%s is missing from the PDF", r.SessionID)
		}
	}
	pages := strings.Count(pdf, "/Type /Page ")
	if pages < 2 || !strings.Contains(pdf, fmt.Sprintf("/Count %d", pages)) {
		t.Fatalf("%d page objects, page tree: %q", pages, pdf[:200])
	}
	if !strings.Contains(pdf, fmt.Sprintf("/Size %d", 4+2*pages)) {
		t.Fatalf("trailer does not count the %d pages' objects", pages)
	}
}

// unescapePDFString reverses escapePDFString and reports whether s is a
// complete literal string body: no bracket without its backslash, no lone
// backslash at the end.
func unescapePDFString(s string) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', ')':
			return "", false
		case '\\':
			if i+1 == len(s) {
				return "", false
			}
			i++
		}
		out.WriteByte(s[i])
	}
	return out.String(), true
}

func TestEscapePDFStringCutsBeforeEscaping(t *testing.T) {
	for _, line := range []string{
		strings.Repeat("a", 199) + `\b`,
		strings.Repeat("a", 199) + "(b",
		strings.Repeat(`)`, 250),
	} {
		got, ok := unescapePDFString(escapePDFString(line))
		if !ok {
			t.Fatalf("escapePDFString(%q...) is not a complete literal string", line[195:])
		}
		if want := line[:200]; got != want {
			t.Fatalf("line kept as %q..., want its first 200 characters", got[190:])
		}
	}
}
