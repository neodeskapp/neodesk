// Package money holds amounts of money as integer minor units of an
// ISO 4217 currency: cents of EUR, yen of JPY, fils of BHD. It checks
// currency codes against an embedded ISO 4217 table, reads and writes
// decimal strings ("1234.50") without floats and computes billed amounts.
package money

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// DefaultCurrency is the server's currency until the billing settings name
// another.
const DefaultCurrency = "EUR"

// ErrUnknownCurrency is the error for a code the ISO 4217 table lacks.
var ErrUnknownCurrency = errors.New("unknown currency")

// ErrInvalidAmount is the error for a decimal string Parse cannot read.
var ErrInvalidAmount = errors.New("invalid amount")

// Valid reports whether code is an active ISO 4217 currency with minor
// units (upper case, as the table has it).
func Valid(code string) bool {
	_, ok := minorDigits[code]
	return ok
}

// Digits is the number of minor digits of code: 0 for JPY, 2 for EUR, 3
// for BHD. ok is false for a code the table lacks.
func Digits(code string) (digits int, ok bool) {
	digits, ok = minorDigits[code]
	return digits, ok
}

// Normalize is code in upper case without spaces around it, and whether
// that is a currency of the table.
func Normalize(code string) (string, bool) {
	code = strings.ToUpper(strings.TrimSpace(code))
	return code, Valid(code)
}

// Currency is one row of the ISO 4217 table.
type Currency struct {
	Code        string `json:"code"`
	MinorDigits int    `json:"minor_digits"`
}

// Currencies is the ISO 4217 table, sorted by code.
func Currencies() []Currency {
	out := make([]Currency, len(codes))
	for i, code := range codes {
		out[i] = Currency{Code: code, MinorDigits: minorDigits[code]}
	}
	return out
}

// Parse reads a decimal string in the currency's major unit ("1234.50",
// "-3", "0.125" for BHD) as minor units. It takes a dot as the decimal
// separator, no thousands separators and at most the currency's minor
// digits after the dot: "1.005" is an error for EUR, never rounded.
func Parse(s, code string) (int64, error) {
	digits, ok := Digits(code)
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownCurrency, code)
	}
	neg, whole, frac, ok := splitDecimal(s)
	if !ok || len(frac) > digits {
		return 0, fmt.Errorf("%w: %q for %s", ErrInvalidAmount, s, code)
	}
	frac += strings.Repeat("0", digits-len(frac))
	v, err := strconv.ParseInt(whole+frac, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q for %s", ErrInvalidAmount, s, code)
	}
	if neg {
		v = -v
	}
	return v, nil
}

// Format writes minor units as a decimal string in the currency's major
// unit with all its minor digits: 123450 EUR is "1234.50", 1235 JPY is
// "1235", 1234 BHD is "1.234". A code the table lacks takes two digits.
func Format(minor int64, code string) string {
	digits, ok := Digits(code)
	if !ok {
		digits = 2
	}
	sign := ""
	u := uint64(minor)
	if minor < 0 {
		sign = "-"
		u = uint64(-(minor + 1)) + 1
	}
	s := strconv.FormatUint(u, 10)
	if digits == 0 {
		return sign + s
	}
	if len(s) <= digits {
		s = strings.Repeat("0", digits-len(s)+1) + s
	}
	return sign + s[:len(s)-digits] + "." + s[len(s)-digits:]
}

// Round reads a decimal string with any number of digits after the dot and
// rounds it half away from zero to the currency's minor units: "1.005" EUR
// is 101, "2.5" JPY is 3, "-2.5" JPY is -3.
func Round(s, code string) (int64, error) {
	digits, ok := Digits(code)
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownCurrency, code)
	}
	neg, whole, frac, ok := splitDecimal(s)
	if !ok {
		return 0, fmt.Errorf("%w: %q for %s", ErrInvalidAmount, s, code)
	}
	frac += strings.Repeat("0", max(0, digits-len(frac)))
	kept, rest := frac[:digits], frac[digits:]
	n, ok := new(big.Int).SetString(whole+kept, 10)
	if !ok {
		return 0, fmt.Errorf("%w: %q for %s", ErrInvalidAmount, s, code)
	}
	if rest != "" && rest[0] >= '5' {
		n.Add(n, big.NewInt(1))
	}
	if !n.IsInt64() {
		return 0, fmt.Errorf("%w: %q for %s is too large", ErrInvalidAmount, s, code)
	}
	v := n.Int64()
	if neg {
		v = -v
	}
	return v, nil
}

// FromFloat is f in the currency's minor units, rounded half away from
// zero from the shortest decimal that reads back as f: 1.005 EUR is 101,
// although the float is a little below 1.005.
func FromFloat(f float64, code string) (int64, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: %v", ErrInvalidAmount, f)
	}
	return Round(strconv.FormatFloat(f, 'f', -1, 64), code)
}

// splitDecimal splits "-1234.50" into its sign, whole and fraction digits.
func splitDecimal(s string) (neg bool, whole, frac string, ok bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "-") {
		neg, s = true, s[1:]
	}
	whole, frac, dot := strings.Cut(s, ".")
	if whole == "" || (dot && frac == "") || !allDigits(whole) || !allDigits(frac) {
		return false, "", "", false
	}
	return neg, whole, frac, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Amount is what minutes cost at ratePerHour (minor units per hour):
// minutes x rate / 60 in integers, rounded half away from zero.
func Amount(minutes int, ratePerHour int64) int64 {
	n := int64(minutes) * ratePerHour
	q, r := n/60, n%60
	switch {
	case r >= 30:
		q++
	case r <= -30:
		q--
	}
	return q
}

// Total is a sum of amounts in one currency.
type Total struct {
	Currency    string `json:"currency"`
	AmountMinor int64  `json:"amount_minor"`
}

// Totals adds amounts per currency and never across currencies.
type Totals struct {
	list []Total
}

// Add counts amount in currency.
func (t *Totals) Add(currency string, amount int64) {
	for i := range t.list {
		if t.list[i].Currency == currency {
			t.list[i].AmountMinor += amount
			return
		}
	}
	t.list = append(t.list, Total{Currency: currency, AmountMinor: amount})
}

// List is one line per currency, sorted by code; an empty list for none.
func (t *Totals) List() []Total {
	out := append([]Total{}, t.list...)
	sort.Slice(out, func(i, j int) bool { return out[i].Currency < out[j].Currency })
	return out
}

// DefaultRoundingMinutes is the billing rounding step, in minutes, of a
// server and a package that set none.
const DefaultRoundingMinutes = 1
