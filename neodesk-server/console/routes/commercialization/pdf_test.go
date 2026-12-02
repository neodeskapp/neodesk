package commercialization_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/neodeskapp/neodesk/neodesk-server/console/routes/internal/routetest"
	"github.com/neodeskapp/neodesk/neodesk-server/pdfdoc/pdftest"
)

// TestReportsPDFIsTheReaders: the console writes the work reports PDF
// from the API server's CSV for the account that asks: the amount, dates
// and durations in the formats of its browser, on US Letter for a reader
// in the US and A4 otherwise, named after the day. (The test console's
// language files lack the PDF's texts, so the labels show as their keys;
// TestPDFLabelsInEveryLanguage covers them.)
func TestReportsPDFIsTheReaders(t *testing.T) {
	api := routetest.NewAPI()
	api.On("GET /api/billing/reports/export?format=csv", 200, "\xef\xbb\xbfsession_id,device_id,org_id,operator_id,summary,category,ticket_ref,billed_minutes,amount,currency,created_at\r\n"+
		"s2,123456789,,e2e_operator,Drucker eingerichtet,hardware,,75,1234.50,EUR,2026-12-02T10:00:00.000Z\r\n")
	w := routetest.New(t, routetest.Options{API: api})
	admin := w.As("admin")
	for _, c := range []struct {
		accept string
		want   []string
		box    string
	}{
		{"de-DE,de;q=0.9", []string{"commercialization.pdf.title", "1.234,50\u00a0€", "02.12.2026, 10:00", "1 Std. 15 Min."}, "/MediaBox [0 0 595.28 841.89]"},
		{"en-US,en;q=0.9", []string{"commercialization.pdf.title", "€1,234.50", "Dec 2, 2026, 10:00\u202fAM", "1 hr 15 min"}, "/MediaBox [0 0 612.00 792.00]"},
		{"en-GB", []string{"€1,234.50", "2 Dec 2026, 10:00"}, "/MediaBox [0 0 595.28 841.89]"},
	} {
		got := admin.Do("GET", "/api/panel/billing/reports/export?format=pdf", "", "Accept-Language", c.accept)
		if got.Status != 200 || got.Header.Get("Content-Type") != "application/pdf" {
			t.Fatalf("%s: %d %s %.200s", c.accept, got.Status, got.Header.Get("Content-Type"), got.Body)
		}
		if name := got.Header.Get("Content-Disposition"); !regexp.MustCompile(`^attachment; filename="billing-reports-\d{4}-\d{2}-\d{2}\.pdf"$`).MatchString(name) {
			t.Errorf("%s: Content-Disposition %q", c.accept, name)
		}
		texts, err := pdftest.Texts([]byte(got.Body))
		if err != nil {
			t.Fatal(err)
		}
		all := strings.Join(texts, "\n")
		for _, want := range c.want {
			if !slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, want) }) {
				t.Errorf("%s: the PDF lacks %q:\n%s", c.accept, want, all)
			}
		}
		if !strings.Contains(got.Body, c.box) {
			t.Errorf("%s: not on %s", c.accept, c.box)
		}
	}
}
