package pack

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// The file names of the pack. Wazuh's API takes rule, decoder and list
// files by name, and NeoDesk touches only names with the neodesk prefix.
const (
	DecodersFile = "neodesk_decoders.xml"
	RulesFile    = "neodesk_rules.xml"
	VectorsFile  = "neodesk_vectors.jsonl"
	ManifestFile = "manifest.json"
)

// MinWazuh is the oldest Wazuh version the pack is proven on: CI runs
// every vector on the versions in .github/test-wazuh/versions.txt.
const MinWazuh = "4.10.0"

// BelowWazuh is the first Wazuh version the pack is not for: 5.0 has no
// XML rules.
const BelowWazuh = "5.0.0"

// Wazuh's range of rule ids for custom rules. The pack's ids, base to
// base plus catalogue.Size minus one, must lie in it.
const (
	CustomFirst = 100000
	CustomLast  = 120000
)

// Kind is what a file of the pack is for.
type Kind string

const (
	Decoders Kind = "decoders"
	Rules    Kind = "rules"
	Vectors  Kind = "vectors"
	Manifest Kind = "manifest"
)

// File is one file of the pack.
type File struct {
	Name string
	Kind Kind
	// Dir is where Wazuh 4.x reads the file, relative to its install
	// folder (/var/ossec); "" for a file that stays with the pack.
	Dir  string
	Data []byte
}

// Pack is the content pack built for one base.
type Pack struct {
	// Version goes up by one whenever the pack built at the default base
	// changes (versions.tsv).
	Version int
	// SHA256 is the hash of the pack at the default base that Version
	// stands for, in hex.
	SHA256 string
	Base   int
	// Files are the decoders, the rules, the vectors and the manifest, in
	// that order.
	Files []File
}

// File returns the pack's file of a name.
func (p *Pack) File(name string) (File, bool) {
	for _, f := range p.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// Options are what an export can change.
type Options struct {
	// Base is the rule id of offset 0; 0 means catalogue.DefaultBase.
	Base int
}

// CheckBase reports whether a base keeps every id of the pack in
// Wazuh's range for custom rules.
func CheckBase(base int) error {
	last := base + catalogue.Size - 1
	if base < CustomFirst || last > CustomLast {
		return fmt.Errorf("base %d puts the rule ids at %d to %d; they must lie from %d to %d, so the base must be from %d to %d",
			base, base, last, CustomFirst, CustomLast, CustomFirst, CustomLast-catalogue.Size+1)
	}
	return nil
}

//go:embed versions.tsv
var versionsTSV []byte

// versionEntry is one line of versions.tsv.
type versionEntry struct {
	Version int
	SHA256  string
}

func parseVersions(b []byte) ([]versionEntry, error) {
	var out []versionEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 2 {
			return nil, fmt.Errorf("versions.tsv line %d: want a version and a hash separated by a tab", n)
		}
		v, err := strconv.Atoi(cols[0])
		if err != nil || v != len(out)+1 {
			return nil, fmt.Errorf("versions.tsv line %d: version %q, want %d", n, cols[0], len(out)+1)
		}
		if len(cols[1]) != 64 {
			return nil, fmt.Errorf("versions.tsv line %d: %q is no SHA-256 in hex", n, cols[1])
		}
		out = append(out, versionEntry{v, cols[1]})
	}
	return out, sc.Err()
}

// versionOf is the version of a pack's hash: the last line's, when the
// hash is the last line's. A pack equal to an older version gets a new
// number too, so the number only goes up.
func versionOf(entries []versionEntry, sum string) (int, bool) {
	if len(entries) == 0 || entries[len(entries)-1].SHA256 != sum {
		return 0, false
	}
	return entries[len(entries)-1].Version, true
}

// Generate builds the pack for a base.
func Generate(opts Options) (*Pack, error) {
	base := opts.Base
	if base == 0 {
		base = catalogue.DefaultBase
	}
	if err := CheckBase(base); err != nil {
		return nil, err
	}
	src, err := sources()
	if err != nil {
		return nil, err
	}
	_, sum, err := src.build(catalogue.DefaultBase)
	if err != nil {
		return nil, err
	}
	entries, err := parseVersions(versionsTSV)
	if err != nil {
		return nil, err
	}
	version, ok := versionOf(entries, sum)
	if !ok {
		return nil, fmt.Errorf("the pack changed and versions.tsv has no version for it (SHA-256 %s): "+
			"run go test ./console/wazuh/pack -run TestPackIsCheckedIn -update", sum)
	}
	bodies, _, err := src.build(base)
	if err != nil {
		return nil, err
	}
	return assemble(bodies, base, version, sum, len(src.rules), len(src.vectors))
}

// DefaultBase is the base of an export without --base.
const DefaultBase = catalogue.DefaultBase

// bodies are the pack's files without their header lines.
type bodies struct {
	decoders, rules, vectors []byte
}

// contentHash is the hash a version stands for.
func contentHash(b bodies) string {
	h := sha256.New()
	for _, part := range []struct {
		name string
		data []byte
	}{{DecodersFile, b.decoders}, {RulesFile, b.rules}, {VectorsFile, b.vectors}} {
		fmt.Fprintf(h, "%s %d\n", part.name, len(part.data))
		h.Write(part.data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// header is the comment at the top of an XML file of the pack.
func header(what string, version, base int) string {
	return fmt.Sprintf(`<!--
  NeoDesk content pack for Wazuh 4.x, version %d: %s.
  Rule ids %d to %d.

  Generated by "neodesk-server wazuh pack export" from NeoDesk's event
  catalogue. Don't edit this file: an update replaces it. Put your own
  rules in a file of your own and hang them on these ids with if_sid.

  Copyright the NeoDesk authors, AGPL-3.0, https://github.com/neodeskapp/neodesk
-->
`, version, what, base, base+catalogue.Size-1)
}

type manifestFile struct {
	Name   string `json:"name"`
	Kind   Kind   `json:"kind"`
	Dir    string `json:"dir,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type manifest struct {
	Name        string `json:"name"`
	Version     int    `json:"version"`
	SHA256      string `json:"sha256"`
	EventSchema int    `json:"event_schema"`
	Wazuh       struct {
		Min   string `json:"min"`
		Below string `json:"below"`
	} `json:"wazuh"`
	Base    int `json:"base"`
	RuleIDs struct {
		First int `json:"first"`
		Last  int `json:"last"`
	} `json:"rule_ids"`
	Rules   int            `json:"rules"`
	Vectors int            `json:"vectors"`
	Files   []manifestFile `json:"files"`
}

// EventSchema is the neodesk.schema of the events the pack's rules are
// written for.
const EventSchema = 1

func assemble(b bodies, base, version int, sum string, rules, vectors int) (*Pack, error) {
	files := []File{
		{Name: DecodersFile, Kind: Decoders, Dir: "etc/decoders",
			Data: append([]byte(header("the decoder for syslog lines of the program neodesk", version, base)), b.decoders...)},
		{Name: RulesFile, Kind: Rules, Dir: "etc/rules",
			Data: append([]byte(header("rules for the events NeoDesk sends to Wazuh", version, base)), b.rules...)},
		{Name: VectorsFile, Kind: Vectors, Data: b.vectors},
	}
	var m manifest
	m.Name, m.Version, m.SHA256, m.EventSchema = "neodesk", version, sum, EventSchema
	m.Wazuh.Min, m.Wazuh.Below = MinWazuh, BelowWazuh
	m.Base = base
	m.RuleIDs.First, m.RuleIDs.Last = base, base+catalogue.Size-1
	m.Rules, m.Vectors = rules, vectors
	for _, f := range files {
		s := sha256.Sum256(f.Data)
		m.Files = append(m.Files, manifestFile{Name: f.Name, Kind: f.Kind, Dir: f.Dir, SHA256: hex.EncodeToString(s[:]), Size: len(f.Data)})
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	files = append(files, File{Name: ManifestFile, Kind: Manifest, Data: append(data, '\n')})
	return &Pack{Version: version, SHA256: sum, Base: base, Files: files}, nil
}
