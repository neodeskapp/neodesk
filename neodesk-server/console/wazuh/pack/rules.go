package pack

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// rule is one rule of the pack before it gets its id: offset, parent
// offset (catalogue.NoParent for the root) and what it matches.
type rule struct {
	offset      int
	parent      int
	level       int
	match       []catalogue.Predicate
	description string
	// groups are the rule's Wazuh groups, neodesk first (the file's group).
	groups     []string
	compliance catalogue.Compliance
	mitre      []string
}

// ruleSources make the pack's rules. The correlation rules (offsets 900
// to 999) join the catalogue's here.
var ruleSources = []func() []rule{catalogueRules}

// catalogueRules are the root rule, the category rules and a rule per row
// that has a parent.
func catalogueRules() []rule {
	root := catalogue.Root()
	out := []rule{{offset: root.Offset, parent: root.Parent, match: root.Match, description: root.Description,
		groups: []string{"neodesk"}}}
	for _, c := range catalogue.Categories() {
		out = append(out, rule{offset: c.Offset, parent: c.Parent, match: c.Match, description: c.Description,
			groups: []string{"neodesk", "neodesk_" + string(c.Category)}})
	}
	for _, r := range catalogue.Rows() {
		if r.Parent == catalogue.NoParent {
			continue
		}
		out = append(out, rule{offset: r.Offset, parent: r.Parent, level: r.Level, match: r.Match,
			description: "NeoDesk: " + r.Description, groups: r.Groups, compliance: r.Compliance, mitre: r.MITRE})
	}
	return out
}

// source is everything the pack is built from.
type source struct {
	rules   []rule // in offset order
	vectors []Vector
}

func sources() (*source, error) {
	var rules []rule
	for _, s := range ruleSources {
		rules = append(rules, s()...)
	}
	if err := checkRules(rules); err != nil {
		return nil, err
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].offset < rules[j].offset })
	vectors, err := buildVectors(rules)
	if err != nil {
		return nil, err
	}
	return &source{rules: rules, vectors: vectors}, nil
}

var (
	fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`)
	groupName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	mitreID   = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// checkRules refuses what the pack can't write as Wazuh reads it: an
// offset twice or out of range, a parent that is no rule or comes after
// its child, a description Wazuh would show differently, names Wazuh
// would split or misread, a value that isn't ASCII.
func checkRules(rules []rule) error {
	byOffset := map[int]rule{}
	for _, r := range rules {
		if r.offset < 0 || r.offset >= catalogue.Size {
			return fmt.Errorf("rule offset %d is outside 0 to %d", r.offset, catalogue.Size-1)
		}
		if _, dup := byOffset[r.offset]; dup {
			return fmt.Errorf("rule offset %d is given twice", r.offset)
		}
		byOffset[r.offset] = r
	}
	for _, r := range rules {
		where := fmt.Sprintf("rule offset %d", r.offset)
		if r.parent != catalogue.NoParent {
			if _, ok := byOffset[r.parent]; !ok {
				return fmt.Errorf("%s: parent %d is no rule of the pack", where, r.parent)
			}
			// Wazuh needs the parent before the child in the file, which
			// is in offset order
			if r.parent >= r.offset {
				return fmt.Errorf("%s: parent %d comes after it", where, r.parent)
			}
		}
		if r.level < 0 || r.level > 16 {
			return fmt.Errorf("%s: level %d is outside 0 to 16", where, r.level)
		}
		if err := checkDescription(r.description); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if len(r.match) == 0 {
			return fmt.Errorf("%s: matches nothing", where)
		}
		for _, p := range r.match {
			if !fieldName.MatchString(p.Field) {
				return fmt.Errorf("%s: field name %q", where, p.Field)
			}
			if p.Value == "" {
				return fmt.Errorf("%s: empty value for %s", where, p.Field)
			}
			for i := 0; i < len(p.Value); i++ {
				if p.Value[i] >= 0x80 {
					return fmt.Errorf("%s: value %q of %s is not ASCII", where, p.Value, p.Field)
				}
			}
		}
		if len(r.groups) == 0 || r.groups[0] != "neodesk" {
			return fmt.Errorf("%s: groups %v don't start with neodesk", where, r.groups)
		}
		for _, g := range append(r.groups, complianceGroups(r.compliance)...) {
			if !groupName.MatchString(g) {
				return fmt.Errorf("%s: group %q", where, g)
			}
		}
		for _, m := range r.mitre {
			if !mitreID.MatchString(m) {
				return fmt.Errorf("%s: MITRE id %q", where, m)
			}
		}
	}
	return nil
}

// checkDescription refuses what Wazuh's XML reader would show other than
// written: it decodes no entities, so &, < and > can't be written at
// all, and it fills in $(field).
func checkDescription(d string) error {
	if d == "" {
		return fmt.Errorf("no description")
	}
	if i := strings.IndexAny(d, "<>&"); i >= 0 {
		return fmt.Errorf("description %q has %q, which Wazuh's XML reader can't take", d, d[i])
	}
	if strings.Contains(d, "$(") {
		return fmt.Errorf("description %q has $(, which Wazuh fills in with a field of the event", d)
	}
	for _, c := range d {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("description %q has a control character", d)
		}
	}
	return nil
}

// complianceGroups are a rule's compliance tags as Wazuh 4.x's group
// names: it moves pci_dss_10.2.4 into rule.pci_dss and so on.
func complianceGroups(c catalogue.Compliance) []string {
	var out []string
	for _, set := range []struct {
		prefix string
		tags   []string
	}{{"pci_dss_", c.PCIDSS}, {"gdpr_", c.GDPR}, {"hipaa_", c.HIPAA}, {"nist_800_53_", c.NIST80053}, {"tsc_", c.TSC}} {
		for _, t := range set.tags {
			out = append(out, set.prefix+t)
		}
	}
	return out
}

// pcreLiteral writes s as a PCRE2 pattern that matches exactly s: letters,
// digits, _ and - as they are, a regex character with a backslash, every
// other byte as \x{hh}, which also keeps &, <, > and quotes out of the
// XML.
func pcreLiteral(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
			b.WriteByte(c)
		case strings.IndexByte(`\.^$|?*+()[]{}`, c) >= 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x{%02x}`, c)
		}
	}
	return b.String()
}

// anchored is the pattern of a field match: the whole value and nothing
// else. \z, not $, which would also take the value with a newline after it.
func anchored(value string) string { return "^" + pcreLiteral(value) + `\z` }

// rulesXML writes the rules file without its header.
func rulesXML(rules []rule, base int) []byte {
	var b strings.Builder
	b.WriteString("<group name=\"neodesk,\">\n")
	for i, r := range rules {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "  <rule id=\"%d\" level=\"%d\">\n", base+r.offset, r.level)
		if r.parent != catalogue.NoParent {
			fmt.Fprintf(&b, "    <if_sid>%d</if_sid>\n", base+r.parent)
		}
		for _, p := range r.match {
			negate := ""
			if p.Negate {
				negate = ` negate="yes"`
			}
			fmt.Fprintf(&b, "    <field name=\"%s\" type=\"pcre2\"%s>%s</field>\n", p.Field, negate, anchored(p.Value))
		}
		fmt.Fprintf(&b, "    <description>%s</description>\n", r.description)
		if len(r.mitre) > 0 {
			b.WriteString("    <mitre>\n")
			for _, m := range r.mitre {
				fmt.Fprintf(&b, "      <id>%s</id>\n", m)
			}
			b.WriteString("    </mitre>\n")
		}
		if groups := append(append([]string(nil), r.groups[1:]...), complianceGroups(r.compliance)...); len(groups) > 0 {
			fmt.Fprintf(&b, "    <group>%s,</group>\n", strings.Join(groups, ","))
		}
		b.WriteString("  </rule>\n")
	}
	b.WriteString("</group>\n")
	return []byte(b.String())
}

// decodersXML writes the decoder file without its header.
//
// The parent decoder neodesk matches the program name only. The program
// name comes from Wazuh's pre-decoder, which reads the RFC 3164 header
// (remoted has taken the <PRI> off before) and drops a pid
// ("neodesk[47]"); PCRE2 matches case-sensitively, where Wazuh's default
// matcher would also take "NeoDesk". The JSON plugin sits in a child,
// neodesk-json, on lines that start with "{": once a decoder has
// children, Wazuh runs only them, so a site's own child of neodesk would
// otherwise switch off the JSON decoding of every NeoDesk line. Alerts
// name the parent: decoder.name is neodesk either way.
func decodersXML() []byte {
	return []byte(`<decoder name="neodesk">
  <program_name type="pcre2">^neodesk$</program_name>
</decoder>

<decoder name="neodesk-json">
  <parent>neodesk</parent>
  <prematch type="pcre2">^{</prematch>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
`)
}


// build writes the files for a base and the hash of what it wrote.
func (s *source) build(base int) (bodies, string, error) {
	vectors, err := vectorsJSONL(s.vectors)
	if err != nil {
		return bodies{}, "", err
	}
	b := bodies{decoders: decodersXML(), rules: rulesXML(s.rules, base), vectors: vectors}
	return b, contentHash(b), nil
}
