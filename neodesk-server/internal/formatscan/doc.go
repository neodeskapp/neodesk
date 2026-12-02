// Package formatscan holds the scan test that keeps the server's text for
// people on the formats standard: values people read go through package
// humanize, never through hand-made format strings (STANDARD.md in the
// formats notes, section 9). The package has no code; its test walks the
// server's non-test Go source.
//
// Findings that predate the guard are listed in testdata/baseline.txt by
// file and rule. The test fails on any finding not in that list and on
// any listed entry that no longer offends, so the list only shrinks. A
// line that formats a machine value on purpose (an HH:MM stored as text,
// an ID in a header) carries the comment "formatscan:ok" with the reason.
package formatscan
