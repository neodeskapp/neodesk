package catalogue

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// LedgerEntry is one line of the ledger of rule ids: an offset and what it
// was given to. The ledger (testdata/rule-ids.tsv) holds every offset the
// catalogue ever gave; a line is never changed or removed. An entry
// without a row is retired: its offset stays taken, and when its event
// type or action comes back, it gets the same offset again.
type LedgerEntry struct {
	Offset int
	// Kind is root, category, event, audit_action or correlation.
	Kind string
	Key  string
}

func (e LedgerEntry) String() string {
	return strconv.Itoa(e.Offset) + "\t" + e.Kind + "\t" + e.Key
}

func (e LedgerEntry) identity() string { return e.Kind + " " + e.Key }

// Given returns what the catalogue gives an offset now: the root rule,
// the category rules and every row, in offset order.
func Given() []LedgerEntry {
	out := []LedgerEntry{{Offset: RootOffset, Kind: "root", Key: "neodesk"}}
	for _, c := range Categories() {
		out = append(out, LedgerEntry{Offset: c.Offset, Kind: "category", Key: string(c.Category)})
	}
	for _, r := range all {
		out = append(out, LedgerEntry{Offset: r.Offset, Kind: string(r.Kind), Key: r.Key})
	}
	for _, c := range correlationRows {
		out = append(out, LedgerEntry{Offset: c.Offset, Kind: string(Correlation), Key: c.Key})
	}
	return out
}

// ParseLedger reads a ledger: lines of offset, kind and key separated by
// tabs; empty lines and lines starting with # are skipped. An offset or an
// identity (kind and key) twice is an error.
func ParseLedger(r io.Reader) ([]LedgerEntry, error) {
	var out []LedgerEntry
	offsets := map[int]string{}
	ids := map[string]int{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		cols := strings.Split(text, "\t")
		if len(cols) != 3 {
			return nil, fmt.Errorf("line %d: want offset, kind and key separated by tabs: %q", n, text)
		}
		off, err := strconv.Atoi(cols[0])
		if err != nil || off < 0 || off >= Size {
			return nil, fmt.Errorf("line %d: offset %q is not a number from 0 to %d", n, cols[0], Size-1)
		}
		switch cols[1] {
		case "root", "category", string(Event), string(AuditAction), string(Correlation):
		default:
			return nil, fmt.Errorf("line %d: kind %q", n, cols[1])
		}
		e := LedgerEntry{Offset: off, Kind: cols[1], Key: cols[2]}
		if other, dup := offsets[off]; dup {
			return nil, fmt.Errorf("line %d: offset %d was given to %s already", n, off, other)
		}
		if o, dup := ids[e.identity()]; dup {
			return nil, fmt.Errorf("line %d: %s has offset %d already", n, e.identity(), o)
		}
		offsets[off], ids[e.identity()] = e.identity(), off
		out = append(out, e)
	}
	return out, sc.Err()
}

// CompareLedgers lists what a newer ledger breaks of an older one: a line
// that is gone or whose offset or identity changed. A newer ledger may
// only add lines. The content job holds the ledger of a change to the one
// on main with it.
func CompareLedgers(older, newer []LedgerEntry) []string {
	byOffset := map[int]LedgerEntry{}
	byID := map[string]LedgerEntry{}
	for _, e := range newer {
		byOffset[e.Offset] = e
		byID[e.identity()] = e
	}
	var out []string
	for _, o := range older {
		n, ok := byOffset[o.Offset]
		switch {
		case !ok:
			if m, moved := byID[o.identity()]; moved {
				out = append(out, fmt.Sprintf("%s moved from offset %d to %d", o.identity(), o.Offset, m.Offset))
			} else {
				out = append(out, fmt.Sprintf("offset %d (%s) is gone from the ledger", o.Offset, o.identity()))
			}
		case n.identity() != o.identity():
			out = append(out, fmt.Sprintf("offset %d was %s and is now %s", o.Offset, o.identity(), n.identity()))
		}
	}
	return out
}

// blockOfEntry is the block an entry's offset must lie in.
func blockOfEntry(kind string) Block {
	switch kind {
	case string(Event):
		return EventBlock()
	case string(AuditAction):
		return AuditActionBlock()
	case string(Correlation):
		return CorrelationBlock()
	}
	return RootBlock()
}

// NextFree is the lowest offset of a block that the ledger and the
// catalogue never gave. New rows take only such offsets, so no offset
// ever means two things.
func NextFree(b Block, ledger []LedgerEntry) int {
	taken := map[int]bool{}
	for _, e := range ledger {
		taken[e.Offset] = true
	}
	for _, e := range Given() {
		taken[e.Offset] = true
	}
	for o := b.First; o <= b.Last; o++ {
		if !taken[o] {
			return o
		}
	}
	return -1
}

// LedgerProblems lists what the entries the catalogue gives (Given) do
// wrong against a ledger, and those the ledger doesn't have yet. An identity
// keeps its offset for ever, an offset never goes to another identity,
// and every offset lies in its block. Only when there are no problems may
// the new entries be appended.
func LedgerProblems(ledger, given []LedgerEntry) (problems []string, added []LedgerEntry) {
	byOffset := map[int]LedgerEntry{}
	byID := map[string]LedgerEntry{}
	for _, e := range ledger {
		byOffset[e.Offset] = e
		byID[e.identity()] = e
	}
	seen := map[int]string{}
	ids := map[string]int{}
	for _, g := range given {
		if o, dup := ids[g.identity()]; dup {
			problems = append(problems, fmt.Sprintf("%s has two rows, at offsets %d and %d", g.identity(), o, g.Offset))
		}
		ids[g.identity()] = g.Offset
		if b := blockOfEntry(g.Kind); !b.Contains(g.Offset) {
			problems = append(problems, fmt.Sprintf("%s: offset %d is outside the block of %s (%d to %d)",
				g.identity(), g.Offset, b.Name, b.First, b.Last))
		}
		if other, dup := seen[g.Offset]; dup {
			problems = append(problems, fmt.Sprintf("offset %d is given to %s and %s", g.Offset, other, g.identity()))
		}
		seen[g.Offset] = g.identity()
		if l, ok := byID[g.identity()]; ok {
			if l.Offset != g.Offset {
				problems = append(problems, fmt.Sprintf("%s has offset %d, but the ledger gave it %d: use %d again",
					g.identity(), g.Offset, l.Offset, l.Offset))
			}
			continue
		}
		if l, ok := byOffset[g.Offset]; ok {
			problems = append(problems, fmt.Sprintf("offset %d of %s was given to %s; give %s offset %d",
				g.Offset, g.identity(), l.identity(), g.identity(), NextFree(blockOfEntry(g.Kind), ledger)))
			continue
		}
		added = append(added, g)
	}
	return problems, added
}
