package money

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// consoleTable is the console's copy of the ISO 4217 table: the console
// turns minor units into amounts with these digits.
var consoleTable = filepath.Join("..", "..", "web-ui", "src", "lib", "serverarea", "currencies.ts")

// consoleTableText is what consoleTable holds for the table of this
// package.
func consoleTableText() string {
	var b strings.Builder
	b.WriteString(`/**
 * ISO 4217: the currencies the server bills in and their minor digits
 * (JPY 0, EUR 2, BHD 3), as package money of the server has them.
 * Amounts arrive as integer minor units; these digits turn them into
 * amounts. Written by the server's test TestConsoleCurrencyTable
 * (NEODESK_WRITE_CURRENCIES=1 rewrites it); don't edit by hand.
 */

export const MINOR_DIGITS: Readonly<Record<string, number>> = {
`)
	for _, c := range Currencies() {
		fmt.Fprintf(&b, "\t%s: %d,\n", c.Code, c.MinorDigits)
	}
	b.WriteString("};\n\n/** The codes, sorted */\nexport const CURRENCY_CODES: readonly string[] = Object.keys(MINOR_DIGITS);\n")
	return strings.Replace(b.String(), ",\n};", "\n};", 1)
}

// TestConsoleCurrencyTable: the console's table is the server's.
func TestConsoleCurrencyTable(t *testing.T) {
	want := consoleTableText()
	if os.Getenv("NEODESK_WRITE_CURRENCIES") == "1" {
		if err := os.WriteFile(consoleTable, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(consoleTable)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s is not the server's ISO 4217 table; run this test with NEODESK_WRITE_CURRENCIES=1", consoleTable)
	}
}
