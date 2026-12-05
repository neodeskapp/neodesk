package catalogue

import (
	"sort"
	"strings"
)

// DefaultBase is the first Wazuh rule id of the content pack. The export
// takes another base for servers whose range is taken.
const DefaultBase = 117000

// Size is how many rule ids the content pack uses from its base: offsets
// run from 0 to Size-1.
const Size = 1000

// Kind tells what a row describes.
type Kind string

const (
	// Event is a row of an event type of the event queue
	// (integrations.Type).
	Event Kind = "event"
	// AuditAction is a row of an action of the audit log. Its rule is a
	// child of the rule of the event type the entry goes out as
	// (audit.entry or one of the signin.* types) and matches
	// neodesk.audit.action.
	AuditAction Kind = "audit_action"
)

// Category is what a row is about. Each has a level 0 rule under the
// root rule and a Wazuh group neodesk_<category>.
type Category string

const (
	Session     Category = "session"     // remote sessions to devices
	SignIn      Category = "signin"      // sign-ins and the console's own sessions, two factor, passwords
	Admin       Category = "admin"       // accounts, roles, organizations, settings of the server
	Fleet       Category = "fleet"       // fleet tasks, workflows, commands, app releases for devices
	Device      Category = "device"      // devices joining, leaving, changing; access to them
	Security    Category = "security"    // what the server refused or detected
	Response    Category = "response"    // actions taken on a device because of an alert
	Alert       Category = "alert"       // NeoDesk's alerts, alert rules, maintenance windows
	Support     Category = "support"     // tickets, help requests, chat
	Integration Category = "integration" // the delivery to Wazuh itself
)

// CategoryRule is the level 0 rule of a category.
type CategoryRule struct {
	Category    Category
	Offset      int
	Description string
}

// RootOffset is the offset of the level 0 root rule that matches every
// NeoDesk event (integration is neodesk).
const RootOffset = 0

var categories = []CategoryRule{
	{Session, 1, "NeoDesk remote sessions"},
	{SignIn, 2, "NeoDesk sign-ins"},
	{Admin, 3, "NeoDesk administration"},
	{Fleet, 4, "NeoDesk fleet tasks"},
	{Device, 5, "NeoDesk devices"},
	{Security, 6, "NeoDesk security detections"},
	{Response, 7, "NeoDesk responses"},
	{Alert, 8, "NeoDesk alerts"},
	{Support, 9, "NeoDesk support"},
	{Integration, 10, "NeoDesk integration events"},
}

// Categories returns the category rules in offset order.
func Categories() []CategoryRule {
	return append([]CategoryRule(nil), categories...)
}

// Block is a range of rule id offsets kept for one kind of rule.
type Block struct {
	Name        string
	First, Last int
}

// The blocks of rule id offsets. Each has room to grow; TestBlocksHaveRoom
// fails when one is full.
var (
	RootBlock        = Block{"root and categories", 0, 49}
	EventBlock       = Block{"event types", 50, 199}
	AuditActionBlock = Block{"audit actions", 200, 899}
	CorrelationBlock = Block{"correlation rules", 900, 999}
)

// Blocks returns the blocks in offset order.
func Blocks() []Block {
	return []Block{RootBlock, EventBlock, AuditActionBlock, CorrelationBlock}
}

// Contains reports whether offset is inside the block.
func (b Block) Contains(offset int) bool { return offset >= b.First && offset <= b.Last }

// BlockOf is the block of a kind's rows.
func BlockOf(k Kind) Block {
	if k == Event {
		return EventBlock
	}
	return AuditActionBlock
}

// Compliance holds the compliance tags of a rule, as the Wazuh 4.x rule
// elements of the same names take them.
type Compliance struct {
	PCIDSS    []string // pci_dss, PCI DSS 3.2.1 requirement
	GDPR      []string // gdpr, GDPR article
	HIPAA     []string // hipaa, HIPAA section
	NIST80053 []string // nist_800_53, NIST SP 800-53 control
	TSC       []string // tsc, AICPA trust services criteria
}

// Empty reports whether the rule has no compliance tag.
func (c Compliance) Empty() bool {
	return len(c.PCIDSS)+len(c.GDPR)+len(c.HIPAA)+len(c.NIST80053)+len(c.TSC) == 0
}

func (c Compliance) clone() Compliance {
	cp := func(s []string) []string { return append([]string(nil), s...) }
	return Compliance{cp(c.PCIDSS), cp(c.GDPR), cp(c.HIPAA), cp(c.NIST80053), cp(c.TSC)}
}

// Row is one event type or audit action with its Wazuh rule.
type Row struct {
	// Offset is the rule id minus the base. It is assigned once and never
	// given to another row, also after this row is gone: people write
	// their own rules on our ids.
	Offset int
	// Key is the event type or the audit action.
	Key  string
	Kind Kind
	// Type is the event type the row's events go out as: Key for an event
	// type, audit.entry or a signin.* type for an audit action.
	Type     string
	Category Category
	// Level is the Wazuh rule level: 3 for routine work, 5 to 8 for
	// changes to access, 10 and up for detections.
	Level int
	// Description is the rule description in plain English, without the
	// "NeoDesk: " the content pack puts before it.
	Description string
	// MITRE are ATT&CK technique ids, only on rows that describe
	// something suspicious.
	MITRE      []string
	Compliance Compliance
	// Groups are the rule's Wazuh groups: neodesk, neodesk_<category>,
	// and Wazuh's authentication_success or authentication_failed for
	// sign-ins.
	Groups []string
}

func (r Row) clone() Row {
	r.MITRE = append([]string(nil), r.MITRE...)
	r.Groups = append([]string(nil), r.Groups...)
	r.Compliance = r.Compliance.clone()
	return r
}

// Rows returns every row in rule id order, as copies.
func Rows() []Row {
	out := make([]Row, len(all))
	for i, r := range all {
		out[i] = r.clone()
	}
	return out
}

// Lookup returns the row of an event type or audit action.
func Lookup(kind Kind, key string) (Row, bool) {
	r, ok := byKey[kind][key]
	if !ok {
		return Row{}, false
	}
	return r.clone(), true
}

// Vector is a row's sample as a test vector: the event line, and the
// rule the content pack must raise for it.
type Vector struct {
	Key  string
	Kind Kind
	// Event is one line of JSON in the field table's form, without the
	// newline.
	Event  []byte
	Offset int
	Level  int
	Groups []string
}

// Vectors returns a vector per row, in rule id order.
func Vectors() []Vector {
	out := make([]Vector, len(all))
	for i, r := range all {
		out[i] = Vector{Key: r.Key, Kind: r.Kind, Event: Sample(r), Offset: r.Offset, Level: r.Level,
			Groups: append([]string(nil), r.Groups...)}
	}
	return out
}

// all is every row in offset order; byKey finds them.
var all, byKey = build()

func build() ([]Row, map[Kind]map[string]Row) {
	rows := make([]Row, 0, len(eventRows)+len(auditRows))
	for _, d := range eventRows {
		rows = append(rows, d.row(Event))
	}
	for _, d := range auditRows {
		rows = append(rows, d.row(AuditAction))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Offset < rows[j].Offset })
	idx := map[Kind]map[string]Row{Event: {}, AuditAction: {}}
	for _, r := range rows {
		idx[r.Kind][r.Key] = r
	}
	return rows, idx
}

// def is a row as the tables write it.
type def struct {
	offset   int
	key      string
	category Category
	level    int
	tags     Compliance
	desc     string
	mitre    []string
}

// row completes a def: its type and its groups.
func (d def) row(k Kind) Row {
	typ := d.key
	if k == AuditAction {
		typ = auditType(d.key)
	}
	groups := []string{"neodesk", "neodesk_" + string(d.category)}
	switch {
	case typ == "signin.succeeded":
		groups = append(groups, "authentication_success")
	case strings.HasPrefix(typ, "signin.") && typ != "signin.second_factor_required":
		groups = append(groups, "authentication_failed")
	}
	return Row{Offset: d.offset, Key: d.key, Kind: k, Type: typ, Category: d.category, Level: d.level,
		Description: d.desc, MITRE: d.mitre, Compliance: d.tags, Groups: groups}
}

// signInActions are the audit actions that go out as signin.* events,
// as integrations.AuditType sorts them; every other action goes out as
// audit.entry. TestAuditRowsHangUnderTheirType holds the two together.
var signInActions = map[string]string{
	"login":                   "signin.succeeded",
	"operator_login":          "signin.succeeded",
	"api_login_success":       "signin.succeeded",
	"login_failed":            "signin.failed",
	"api_login_failed":        "signin.failed",
	"api_login_banned_device": "signin.failed",
	"login_blocked":           "signin.blocked",
	"api_login_blocked":       "signin.blocked",
	"login_locked_out":        "signin.locked_out",
	"login_second_factor":     "signin.second_factor_required",
	"api_login_tfa_required":  "signin.second_factor_required",
	"totp_failed":             "signin.second_factor_failed",
	"totp_unavailable":        "signin.second_factor_failed",
}

// auditType is the event type an audit action goes out as.
func auditType(action string) string {
	if t, ok := signInActions[action]; ok {
		return t
	}
	return "audit.entry"
}
