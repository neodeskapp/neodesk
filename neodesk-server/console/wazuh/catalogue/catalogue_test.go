package catalogue

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var update = flag.Bool("update", false, "append newly given offsets to testdata/rule-ids.tsv")

const ledgerPath = "testdata/rule-ids.tsv"

// entry is a line of the ledger: an offset and what it was given to.
type entry struct {
	offset  int
	kind    string // root, category, event, audit_action
	key     string
	retired bool
}

func (e entry) String() string {
	state := "in use"
	if e.retired {
		state = "retired"
	}
	return fmt.Sprintf("%d\t%s\t%s\t%s", e.offset, e.kind, e.key, state)
}

// given is every offset the catalogue uses now.
func given() []entry {
	out := []entry{{offset: RootOffset, kind: "root", key: "neodesk"}}
	for _, c := range Categories() {
		out = append(out, entry{offset: c.Offset, kind: "category", key: string(c.Category)})
	}
	for _, r := range Rows() {
		out = append(out, entry{offset: r.Offset, kind: string(r.Kind), key: r.Key})
	}
	return out
}

func readLedger(t *testing.T) []entry {
	t.Helper()
	f, err := os.Open(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []entry
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		cols := strings.Split(text, "\t")
		off, err := strconv.Atoi(cols[0])
		if len(cols) != 4 || err != nil || (cols[3] != "in use" && cols[3] != "retired") {
			t.Fatalf("%s:%d: want offset, kind, key, \"in use\" or \"retired\" separated by tabs: %q", ledgerPath, n, text)
		}
		out = append(out, entry{offset: off, kind: cols[1], key: cols[2], retired: cols[3] == "retired"})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// nextFree is the lowest offset of a block that neither the ledger nor
// the catalogue has given.
func nextFree(b Block, ledger []entry) int {
	taken := map[int]bool{}
	for _, e := range ledger {
		taken[e.offset] = true
	}
	for _, e := range given() {
		taken[e.offset] = true
	}
	for o := b.First; o <= b.Last; o++ {
		if !taken[o] {
			return o
		}
	}
	return -1
}

func blockOfEntry(kind string) Block {
	switch kind {
	case "event":
		return EventBlock
	case "audit_action":
		return AuditActionBlock
	}
	return RootBlock
}

// An offset keeps what it was given to, also after that is gone: the
// ledger has every offset ever given, and each row must match its line.
func TestRuleIDsAreGivenOnce(t *testing.T) {
	ledger := readLedger(t)
	byOffset := map[int]entry{}
	for _, e := range ledger {
		if _, dup := byOffset[e.offset]; dup {
			t.Fatalf("%s: offset %d twice", ledgerPath, e.offset)
		}
		byOffset[e.offset] = e
	}
	now := map[int]entry{}
	var added []entry
	for _, g := range given() {
		now[g.offset] = g
		l, ok := byOffset[g.offset]
		switch {
		case !ok && *update:
			added = append(added, g)
		case !ok:
			t.Errorf("offset %d (%s %s) is not in %s: run go test -run TestRuleIDsAreGivenOnce -update",
				g.offset, g.kind, g.key, ledgerPath)
		case l.kind != g.kind || l.key != g.key:
			t.Errorf("offset %d is %s %s, but it was given to %s %s before; give %s %s offset %d instead",
				g.offset, g.kind, g.key, l.kind, l.key, g.kind, g.key, nextFree(blockOfEntry(g.kind), ledger))
		case l.retired:
			t.Errorf("offset %d of %s %s is retired; give it offset %d instead",
				g.offset, g.kind, g.key, nextFree(blockOfEntry(g.kind), ledger))
		}
	}
	for _, l := range ledger {
		if _, ok := now[l.offset]; !ok && !l.retired {
			t.Errorf("offset %d (%s %s) has no row any more: mark its line in %s retired", l.offset, l.kind, l.key, ledgerPath)
		}
	}
	if len(added) > 0 {
		f, err := os.OpenFile(ledgerPath, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range added {
			fmt.Fprintln(f, e)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("added %d offsets to %s", len(added), ledgerPath)
	}
}

func TestOffsetsAreUniqueAndInTheirBlocks(t *testing.T) {
	seen := map[int]string{}
	for _, g := range given() {
		what := g.kind + " " + g.key
		if other, dup := seen[g.offset]; dup {
			t.Errorf("offset %d: %s and %s", g.offset, other, what)
		}
		seen[g.offset] = what
		if b := blockOfEntry(g.kind); !b.Contains(g.offset) {
			t.Errorf("%s: offset %d is outside the block of %s (%d to %d)", what, g.offset, b.Name, b.First, b.Last)
		}
	}
	if !RootBlock.Contains(RootOffset) {
		t.Error("root outside its block")
	}
}

// A full block means the next row has no id: make room before it comes.
func TestBlocksHaveRoom(t *testing.T) {
	ledger := readLedger(t)
	for _, b := range Blocks() {
		if b.First < 0 || b.Last >= Size || b.First > b.Last {
			t.Errorf("block %s (%d to %d) is outside 0 to %d", b.Name, b.First, b.Last, Size-1)
		}
		if nextFree(b, ledger) < 0 {
			t.Errorf("block %s (%d to %d) is full", b.Name, b.First, b.Last)
		}
	}
	for i := 1; i < len(Blocks()); i++ {
		if Blocks()[i].First != Blocks()[i-1].Last+1 {
			t.Errorf("blocks %s and %s don't meet", Blocks()[i-1].Name, Blocks()[i].Name)
		}
	}
}

var mitreID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

func TestRowsAreWellFormed(t *testing.T) {
	cats := map[Category]bool{}
	for _, c := range Categories() {
		cats[c.Category] = true
	}
	keys := map[Kind]map[string]bool{Event: {}, AuditAction: {}}
	for _, r := range Rows() {
		what := string(r.Kind) + " " + r.Key
		if r.Key == "" || keys[r.Kind] == nil {
			t.Errorf("%s: no key or kind", what)
			continue
		}
		if keys[r.Kind][r.Key] {
			t.Errorf("%s twice", what)
		}
		keys[r.Kind][r.Key] = true
		if !cats[r.Category] {
			t.Errorf("%s: category %q", what, r.Category)
		}
		if r.Level < 3 || r.Level > 15 {
			t.Errorf("%s: level %d is outside 3 to 15", what, r.Level)
		}
		d := r.Description
		if d == "" || !unicode.IsUpper([]rune(d)[0]) || strings.HasSuffix(d, ".") || len(d) > 100 {
			t.Errorf("%s: description %q: a capital first, no full stop, at most 100 bytes", what, d)
		}
		for _, m := range r.MITRE {
			if !mitreID.MatchString(m) {
				t.Errorf("%s: MITRE id %q", what, m)
			}
		}
		// MITRE only where something suspicious is described
		if len(r.MITRE) > 0 && r.Level < 8 {
			t.Errorf("%s: MITRE %v on a row of level %d", what, r.MITRE, r.Level)
		}
		if len(r.Groups) < 2 || r.Groups[0] != "neodesk" || r.Groups[1] != "neodesk_"+string(r.Category) {
			t.Errorf("%s: groups %v", what, r.Groups)
		}
		if r.Kind == Event && r.Type != r.Key {
			t.Errorf("%s: type %s", what, r.Type)
		}
	}
}

// The tags rows may carry, with the numbering Wazuh's own rules use. A
// tag outside this list is a typo or needs adding here on purpose.
var knownTags = map[string][]string{
	"pci_dss":     {"10.2.1", "10.2.2", "10.2.3", "10.2.4", "10.2.5", "10.2.6", "10.2.7"},
	"gdpr":        {"IV_32.2", "IV_35.7.d"},
	"hipaa":       {"164.312.a.1", "164.312.b", "164.312.d"},
	"nist_800_53": {"AC.2", "AC.3", "AC.6", "AC.7", "AC.17", "AU.9", "AU.14", "CM.3", "CM.8", "SI.4"},
	"tsc":         {"CC6.1", "CC6.2", "CC6.3", "CC6.8", "CC7.2", "CC7.3", "CC8.1"},
}

func TestComplianceTagsAreKnown(t *testing.T) {
	for _, r := range Rows() {
		for name, tags := range map[string][]string{"pci_dss": r.Compliance.PCIDSS, "gdpr": r.Compliance.GDPR,
			"hipaa": r.Compliance.HIPAA, "nist_800_53": r.Compliance.NIST80053, "tsc": r.Compliance.TSC} {
			for _, tag := range tags {
				if !contains(knownTags[name], tag) {
					t.Errorf("%s %s: %s tag %q is not known", r.Kind, r.Key, name, tag)
				}
			}
		}
		// Detections and changes to access are what the requirements ask
		// to log, so they carry tags.
		if r.Level >= 5 && r.Compliance.Empty() && r.Category != Alert && r.Category != Support && r.Category != Fleet {
			t.Errorf("%s %s: level %d without compliance tags", r.Kind, r.Key, r.Level)
		}
	}
}

func TestSamplesPassTheFieldTable(t *testing.T) {
	vectors := Vectors()
	rows := Rows()
	if len(vectors) != len(rows) {
		t.Fatalf("%d vectors for %d rows", len(vectors), len(rows))
	}
	for i, v := range vectors {
		r := rows[i]
		if v.Key != r.Key || v.Kind != r.Kind || v.Offset != r.Offset || v.Level != r.Level ||
			strings.Join(v.Groups, ",") != strings.Join(r.Groups, ",") {
			t.Fatalf("vector %d is %s %s, row is %s %s", i, v.Kind, v.Key, r.Kind, r.Key)
		}
		if err := Check(v.Event); err != nil {
			t.Errorf("%s %s: sample breaks the field table: %v", v.Kind, v.Key, err)
			continue
		}
		var ev struct {
			Neodesk struct {
				Event struct{ Type, Category, Action string }
				Audit *struct{ Action string }
			}
		}
		if err := json.Unmarshal(v.Event, &ev); err != nil {
			t.Fatal(err)
		}
		e := ev.Neodesk.Event
		if e.Type != r.Type || e.Category != string(r.Category) {
			t.Errorf("%s %s: sample has type %s and category %s", v.Kind, v.Key, e.Type, e.Category)
		}
		if r.Kind == AuditAction && (ev.Neodesk.Audit == nil || ev.Neodesk.Audit.Action != r.Key || e.Action != r.Key) {
			t.Errorf("%s: sample doesn't carry the action", v.Key)
		}
	}
}

// Generators write files from the walk, so its order is fixed and what
// they get can't change the catalogue.
func TestWalkIsStable(t *testing.T) {
	rows := Rows()
	for i := 1; i < len(rows); i++ {
		if rows[i].Offset <= rows[i-1].Offset {
			t.Fatalf("rows out of order at %s %s", rows[i].Kind, rows[i].Key)
		}
	}
	rows[0].Groups[0] = "changed"
	rows[0].Compliance.PCIDSS = append(rows[0].Compliance.PCIDSS, "changed")
	if again := Rows(); again[0].Groups[0] != "neodesk" || contains(again[0].Compliance.PCIDSS, "changed") {
		t.Fatal("Rows hands out the catalogue itself")
	}
	f := Fields()
	f[0].Values[0] = "changed"
	if Fields()[0].Values[0] != "neodesk" {
		t.Fatal("Fields hands out the table itself")
	}
	r, ok := Lookup(AuditAction, "role_changed")
	if !ok || r.Kind != AuditAction || r.Type != "audit.entry" {
		t.Fatalf("Lookup role_changed: %+v %v", r, ok)
	}
	if _, ok := Lookup(Event, "role_changed"); ok {
		t.Fatal("Lookup found an audit action as an event")
	}
	if string(Sample(r)) != string(Sample(r)) {
		t.Fatal("Sample is not the same twice")
	}
}
