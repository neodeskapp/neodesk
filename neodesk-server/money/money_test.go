package money

import (
	"errors"
	"math"
	"testing"
)

// A sample of ISO 4217 list one, checked against the published list.
func TestTableSample(t *testing.T) {
	want := map[string]int{
		"EUR": 2, "USD": 2, "GBP": 2, "CHF": 2, "PLN": 2, "SEK": 2, "INR": 2,
		"JPY": 0, "KRW": 0, "ISK": 0, "CLP": 0, "VND": 0, "XOF": 0,
		"BHD": 3, "KWD": 3, "OMR": 3, "JOD": 3, "TND": 3, "IQD": 3, "LYD": 3,
		"CLF": 4, "UYW": 4,
		"XCG": 2, "ZWG": 2, "VES": 2, "MRU": 2, "STN": 2,
	}
	for code, digits := range want {
		if got, ok := Digits(code); !ok || got != digits {
			t.Errorf("Digits(%s) = %d, %v; want %d", code, got, ok, digits)
		}
	}
	for _, code := range []string{"", "eur", "XAU", "XXX", "XTS", "XDR", "HRK", "DEM", "BTC", "EURO"} {
		if Valid(code) {
			t.Errorf("Valid(%q) = true", code)
		}
	}
	list := Currencies()
	if len(list) < 150 || len(list) > 190 {
		t.Fatalf("the table has %d currencies", len(list))
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].Code >= list[i].Code {
			t.Fatalf("Currencies is not sorted at %s, %s", list[i-1].Code, list[i].Code)
		}
	}
}

func TestNormalize(t *testing.T) {
	if code, ok := Normalize(" jpy "); code != "JPY" || !ok {
		t.Errorf("Normalize(jpy) = %q, %v", code, ok)
	}
	if _, ok := Normalize("zzz"); ok {
		t.Error("Normalize(zzz) is valid")
	}
}

func TestParseAndFormat(t *testing.T) {
	cases := []struct {
		s, code string
		minor   int64
		out     string
	}{
		{"1234.50", "EUR", 123450, "1234.50"},
		{"1234.5", "EUR", 123450, "1234.50"},
		{"1234", "EUR", 123400, "1234.00"},
		{"0.05", "EUR", 5, "0.05"},
		{"-0.05", "EUR", -5, "-0.05"},
		{"0", "EUR", 0, "0.00"},
		{"1235", "JPY", 1235, "1235"},
		{"1.234", "BHD", 1234, "1.234"},
		{"0.001", "BHD", 1, "0.001"},
		{"12.3456", "CLF", 123456, "12.3456"},
	}
	for _, c := range cases {
		got, err := Parse(c.s, c.code)
		if err != nil || got != c.minor {
			t.Errorf("Parse(%q, %s) = %d, %v; want %d", c.s, c.code, got, err, c.minor)
		}
		if out := Format(c.minor, c.code); out != c.out {
			t.Errorf("Format(%d, %s) = %q; want %q", c.minor, c.code, out, c.out)
		}
	}
	for _, c := range []struct{ s, code string }{
		{"1.005", "EUR"}, {"1.5", "JPY"}, {"1,50", "EUR"}, {"1 234", "EUR"}, {"", "EUR"},
		{".5", "EUR"}, {"5.", "EUR"}, {"1e3", "EUR"}, {"+1", "EUR"}, {"--1", "EUR"},
		{"99999999999999999999", "EUR"},
	} {
		if v, err := Parse(c.s, c.code); !errors.Is(err, ErrInvalidAmount) {
			t.Errorf("Parse(%q, %s) = %d, %v; want ErrInvalidAmount", c.s, c.code, v, err)
		}
	}
	if _, err := Parse("1", "XYZ"); !errors.Is(err, ErrUnknownCurrency) {
		t.Errorf("Parse with XYZ: %v", err)
	}
	if got := Format(math.MinInt64, "EUR"); got != "-92233720368547758.08" {
		t.Errorf("Format(MinInt64) = %q", got)
	}
}

// Rounding is half away from zero, on the decimal the float stands for.
func TestRoundAndFromFloat(t *testing.T) {
	cases := []struct {
		f     float64
		code  string
		minor int64
	}{
		{1.005, "EUR", 101},
		{1.004, "EUR", 100},
		{-1.005, "EUR", -101},
		{2.675, "EUR", 268},
		{12.5, "EUR", 1250},
		{0.5, "JPY", 1},
		{1.5, "JPY", 2},
		{2.5, "JPY", 3},
		{-2.5, "JPY", -3},
		{2.4999, "JPY", 2},
		{1.0005, "BHD", 1001},
		{1.0004, "BHD", 1000},
		{0.1 + 0.2, "EUR", 30},
		{1e-7, "EUR", 0},
		{123456789.125, "EUR", 12345678913},
	}
	for _, c := range cases {
		if got, err := FromFloat(c.f, c.code); err != nil || got != c.minor {
			t.Errorf("FromFloat(%v, %s) = %d, %v; want %d", c.f, c.code, got, err, c.minor)
		}
	}
	if _, err := FromFloat(math.NaN(), "EUR"); err == nil {
		t.Error("FromFloat(NaN) is no error")
	}
	if _, err := FromFloat(1e300, "EUR"); err == nil {
		t.Error("FromFloat(1e300) is no error")
	}
	if got, err := Round("0.0049999", "EUR"); err != nil || got != 0 {
		t.Errorf("Round(0.0049999) = %d, %v", got, err)
	}
}

// minutes x rate per hour / 60, half away from zero.
func TestAmount(t *testing.T) {
	cases := []struct {
		minutes int
		rate    int64
		want    int64
	}{
		{60, 9000, 9000},              // EUR 90.00 an hour, one hour
		{1, 9000, 150},                // 1.50
		{7, 1000, 117},                // 116.67 rounds up
		{1, 30, 1},                    // 0.5 minor rounds away from zero
		{1, 29, 0},                    // 0.4833
		{1, 90, 2},                    // 1.5 rounds to 2
		{3, 50, 3},                    // 2.5 rounds to 3
		{1, 6000, 100},                // JPY 6000 an hour: 100 yen a minute
		{1, 1001, 17},                 // JPY 16.68
		{1, 25500, 425},               // BHD 25.500 an hour: 0.425 a minute
		{10, 1, 0},                    // 0.1667
		{0, 9000, 0},                  // nothing billed
		{1, -30, -1},                  // a credit rounds away from zero as well
		{525600, 1000000, 8760000000}, // a year at 10000.00 an hour
	}
	for _, c := range cases {
		if got := Amount(c.minutes, c.rate); got != c.want {
			t.Errorf("Amount(%d, %d) = %d; want %d", c.minutes, c.rate, got, c.want)
		}
	}
}

func TestTotalsNeverMixCurrencies(t *testing.T) {
	var tot Totals
	if got := tot.List(); got == nil || len(got) != 0 {
		t.Fatalf("empty totals = %#v", got)
	}
	tot.Add("JPY", 300)
	tot.Add("EUR", 150)
	tot.Add("EUR", 50)
	got := tot.List()
	want := []Total{{"EUR", 200}, {"JPY", 300}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("totals = %#v; want %#v", got, want)
	}
}
