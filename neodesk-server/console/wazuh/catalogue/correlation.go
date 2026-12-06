package catalogue

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Correlation is the kind of a correlation rule: a rule over several
// events, or over one event and a list NeoDesk keeps in Wazuh.
const Correlation Kind = "correlation"

// Ref names a row by kind and key. Children also takes the rows that hang
// under it in the rule tree (the actions of a sign-in type).
type Ref struct {
	Kind     Kind
	Key      string
	Children bool
}

func ev(key string) Ref     { return Ref{Kind: Event, Key: key} }
func evTree(key string) Ref { return Ref{Kind: Event, Key: key, Children: true} }
func act(key string) Ref    { return Ref{Kind: AuditAction, Key: key} }
func acts(keys ...string) []Ref {
	out := make([]Ref, len(keys))
	for i, k := range keys {
		out[i] = act(k)
	}
	return out
}

// Lookups of a CDB list, as Wazuh 4.x names them.
const (
	MatchKey    = "match_key"
	NotMatchKey = "not_match_key"
)

// ListCheck is a lookup of a field of the event in one of the lists the
// pack ships (Lists).
type ListCheck struct {
	Field  string
	List   string
	Lookup string
}

// FieldPattern is a condition on a field of the event as a PCRE2 pattern,
// written into the rule as it is.
type FieldPattern struct {
	Field   string
	Pattern string
}

// Constant is a threshold or time of a correlation rule with the reason
// for its value; the README states them.
type Constant struct {
	Name   string
	Value  string
	Reason string
}

// CorrelationRow is a rule over several events: Wazuh counts earlier
// events (Frequency and CountGroup, or After), or looks a field up in a
// list, or checks the manager's clock.
type CorrelationRow struct {
	// Offset is the rule id minus the base, in CorrelationBlock, given
	// once like every offset.
	Offset int
	// Key names the rule in the ledger.
	Key         string
	Category    Category
	Level       int
	Description string
	MITRE       []string
	Compliance  Compliance
	// Groups are the rule's groups: neodesk, neodesk_<category>, then its
	// own.
	Groups []string
	// On are the rows whose rules the rule hangs on (if_sid): an event
	// that reaches one of them is checked against this rule.
	On []Ref
	// Frequency is how many events, the current one included, must have
	// matched within Timeframe; 0 for a rule that doesn't count.
	Frequency int
	// Counts are the rows whose events are counted. With one rule it is
	// named directly (if_matched_sid); with several, CountGroup is a
	// group every counted rule carries (if_matched_group), added to the
	// rows here unless they have it already.
	Counts     []Ref
	CountGroup string
	// After is the offset of the correlation rule that must have fired
	// within Timeframe before (if_matched_sid); NoParent when none.
	After int
	// Timeframe is the window in seconds of Frequency, CountGroup or
	// After.
	Timeframe int
	// Same are fields the counted events share with the current one,
	// Different fields each of them has another value in.
	Same, Different []string
	// Patterns are more conditions on the current event.
	Patterns []FieldPattern
	// Lists are lookups the current event must pass.
	Lists []ListCheck
	// Time and Weekday are conditions on the manager's clock, as Wazuh
	// writes them: "!07:00 - 19:00", "weekends".
	Time, Weekday string
	Constants     []Constant
	// Catches and Misses say in plain words what the rule finds and what
	// it can't, for the README.
	Catches, Misses string
	// Sequences are its test cases: events in order with the rule each
	// must raise.
	Sequences []Sequence
	// Pending lists the rows of On and Counts that have no rule yet (the
	// event types of plan A2 that aren't in the catalogue). A pending
	// rule is in the ledger but not in the pack.
	Pending []Ref
}

// Active reports whether the pack writes the rule: every row it hangs on
// and counts has a rule.
func (c CorrelationRow) Active() bool { return len(c.Pending) == 0 }

// Sequence is a test of a correlation rule: events sent in order through
// one logtest session, each with the rule it must raise.
type Sequence struct {
	Name string
	// Fires says whether the sequence ends in the correlation rule; a
	// sequence that must not fire ends in a row's own rule.
	Fires bool
	// Lists sets lists for the sequence: nil leaves them as they are
	// (the sequence doesn't depend on them), an entry with no lines needs
	// that list empty. Entries are lines "key:value".
	Lists map[string][]string
	Steps []Step
}

// Step is one event of a sequence and the rule it must raise.
type Step struct {
	Event []byte
	// Offset is the rule the event must raise, unless one of Clocks
	// holds.
	Offset int
	// Clocks are conditions of the manager's clock, tried in order: the
	// first that holds names the rule instead of Offset.
	Clocks []ClockCase
}

// ClockCase is a condition of the manager's clock as Wazuh writes it
// ("time !07:00 - 19:00", "weekday weekends") and the rule that holds
// under it.
type ClockCase struct {
	Clock  string
	Offset int
}

// The correlation rules' thresholds. Each is stated with its reason in
// the rule's Constants and in contrib/wazuh/README.md.
const (
	failedSignIns         = 6
	failedSignInWindow    = 300
	successAfterWindow    = 900
	removedDevices        = 10
	removedDevicesWindow  = 600
	taskDevicesPattern    = `^(?:[5-9][0-9]|[1-9][0-9]{2,})\z`
	roleThenUseWindow     = 600
	workHours             = "!07:00 - 19:00"
	weekend               = "weekends"
	operatorDevices       = 10
	operatorDevicesWindow = 600
	auditReuseWindow      = 21600
)

// The lists the pack ships. NeoDesk fills them through Wazuh's API later;
// the pack ships each with a header and no entries.
const (
	ListServers         = "neodesk-servers"
	ListCriticalDevices = "neodesk-critical-devices"
	ListOperators       = "neodesk-operators"
	ListDeviceAgents    = "neodesk-device-agents"
	ListWorkHours       = "neodesk-work-hours"
)

// ListMaintained is the entry NeoDesk writes into a list a rule checks
// for an account's absence (not_match_key). Every event has integration
// = neodesk, so a rule that also looks up integration in the list does
// nothing while the list is empty, instead of alerting on every event.
const ListMaintained = "neodesk:maintained"

// List is one CDB list of the pack: a text file of lines "key:value" in
// etc/lists that Wazuh compiles.
type List struct {
	Name string
	// Key and Value say what a line holds; KeyPattern and ValuePattern
	// are what NeoDesk and people may write there (CDB keys can't hold
	// every character, see the README).
	Key, Value               string
	KeyPattern, ValuePattern string
	Description              string
	// Maintained marks a list a rule checks for absence: it carries
	// ListMaintained once NeoDesk keeps it.
	Maintained bool
}

// Key and value patterns of the lists. A CDB key ends at the first colon
// unless the whole key is in double quotes, and a double quote inside a
// key breaks the lookup (measured on 4.14.11); a line without a colon is
// skipped, which is what the header lines use.
const (
	idPattern     = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`
	digitsPattern = `^[0-9]{1,20}$`
	hostPattern   = `^(?:[a-z0-9][a-z0-9.-]{0,252}|[0-9.]{7,15}|"[0-9a-f:.]{2,45}")$`
	namePattern   = `^[^"\x00-\x1f\x7f]{0,200}$`
)

var lists = []List{
	{Name: ListServers, Key: "host name or address of a NeoDesk server or relay (IPv6 in double quotes)", Value: "server or relay",
		KeyPattern: hostPattern, ValuePattern: `^(?:server|relay)$`,
		Description: "The NeoDesk servers and relays of this installation, for the endpoint rules of the device audit file."},
	{Name: ListCriticalDevices, Key: "NeoDesk device id", Value: "device name, for people reading the list",
		KeyPattern: idPattern, ValuePattern: namePattern,
		Description: "Devices whose remote sessions always raise an alert."},
	{Name: ListOperators, Key: "NeoDesk account id", Value: "user name, for people reading the list",
		KeyPattern: digitsPattern, ValuePattern: namePattern, Maintained: true,
		Description: "Accounts that already started fleet tasks; a large task by an account not in it raises an alert."},
	{Name: ListDeviceAgents, Key: "Wazuh agent id", Value: "NeoDesk device id",
		KeyPattern: digitsPattern, ValuePattern: idPattern,
		Description: "Which Wazuh agent runs on which NeoDesk device."},
	{Name: ListWorkHours, Key: "NeoDesk device id", Value: "device name, for people reading the list",
		KeyPattern: idPattern, ValuePattern: namePattern,
		Description: "Devices that are used only in working hours; a session outside them raises an alert."},
}

// Lists returns the lists the pack ships, in file order.
func Lists() []List { return append([]List(nil), lists...) }

// The device ids, accounts and addresses of the sequences. The ids of
// listed devices are no NeoDesk device ids, so an install's check can't
// meet them in a site's own lists.
const (
	seqCritical  = "vector-critical-device"
	seqWorkHours = "vector-work-hours-device"
	seqOther     = "vector-unlisted-device"
)

// correlationRows are the correlation rules, in offset order. Offsets
// come from CorrelationBlock (900 to 999).
var correlationRows = []CorrelationRow{
	{
		Offset: 900, Key: "signin.failures_from_one_address", Category: SignIn, Level: 10,
		Description: "Many failed sign-ins from one address", MITRE: []string{"T1110"}, Compliance: tAuthFail,
		Groups:    []string{"authentication_failures"},
		On:        []Ref{evTree("signin.failed"), evTree("signin.blocked"), evTree("signin.second_factor_failed")},
		Frequency: failedSignIns, Counts: signInFailures, CountGroup: "authentication_failed", Timeframe: failedSignInWindow,
		Same: []string{"neodesk.actor.ip"}, After: NoParent,
		Constants: []Constant{
			{"failed sign-ins", fmt.Sprint(failedSignIns), "more than a person mistyping a password a few times, and below NeoDesk's own limits (10 per account and address, 30 per address in 15 minutes), so Wazuh sees the attempt while NeoDesk still lets it through"},
			{"time frame", fmt.Sprint(failedSignInWindow, " s"), "a burst of guesses, not a day of typos"},
		},
		Catches: "Password guessing from one address, also across several accounts (spraying), at the console, the client and the second factor.",
		Misses:  "Guessing spread over many addresses, and slower than six tries in five minutes. Wazuh counts again after each alert: the 12th failure raises it again.",
	},
	{
		Offset: 901, Key: "signin.success_after_failures", Category: SignIn, Level: 12,
		Description: "Signed in from an address right after many failed sign-ins from it", MITRE: []string{"T1110"}, Compliance: tAuthFail,
		Groups: []string{"authentication_success"},
		On:     []Ref{evTree("signin.succeeded")},
		After:  900, Timeframe: successAfterWindow, Same: []string{"neodesk.actor.ip"},
		Constants: []Constant{
			{"time frame", fmt.Sprint(successAfterWindow, " s"), "NeoDesk's own window for failed sign-ins (15 minutes)"},
		},
		Catches: "A guessed password: a sign-in that works from an address that just raised the failed sign-in rule.",
		Misses:  "A success after fewer than six failures, or from another address than the failures. Every sign-in from that address in the 15 minutes raises it, also the owner's own.",
	},
	{
		Offset: 902, Key: "device.mass_removal", Category: Device, Level: 12,
		Description: "Many devices deleted or banned by one account", MITRE: []string{"T1531"}, Compliance: tDevice,
		On:        removals,
		Frequency: removedDevices, Counts: removals, CountGroup: "neodesk_device_removal", Timeframe: removedDevicesWindow,
		Same: []string{"neodesk.actor.id"}, After: NoParent,
		Constants: []Constant{
			{"deletions and bans", fmt.Sprint(removedDevices), "more than cleaning up a few old devices by hand"},
			{"time frame", fmt.Sprint(removedDevicesWindow, " s"), "an account cutting the IT team off from many devices at once"},
		},
		Catches: "One account (or API token) deleting or banning devices one after another.",
		Misses:  "A bulk delete is one audit entry and counts once, whatever number of devices it removed (its own rule raises it). Removals by several accounts are counted per account.",
	},
	{
		Offset: 903, Key: "fleet.large_task_by_new_account", Category: Fleet, Level: 12,
		Description: "Fleet task for many devices started by an account that never started one", MITRE: []string{"T1072"}, Compliance: tFleet,
		On:       []Ref{ev("fleet.task_started")},
		Patterns: []FieldPattern{{Field: "neodesk.task.device_count", Pattern: taskDevicesPattern}},
		Lists: []ListCheck{
			{Field: "integration", List: ListOperators, Lookup: MatchKey},
			{Field: "neodesk.actor.id", List: ListOperators, Lookup: NotMatchKey},
		},
		After: NoParent,
		Constants: []Constant{
			{"devices", "50 or more", "a task larger than the trials and small groups a new admin starts with"},
		},
		Catches: "A large script run by an account NeoDesk hasn't seen start a fleet task: NeoDesk keeps neodesk-operators filled with the accounts that did, which is the memory Wazuh's rules don't have.",
		Misses:  "Accounts in the list, tasks for fewer than 50 devices, and everything while the list is empty or NeoDesk doesn't keep it (no neodesk:maintained line). Written once the fleet.task_started events are in the catalogue.",
	},
	{
		Offset: 904, Key: "admin.role_changed_then_used", Category: Admin, Level: 10,
		Description: "Role changed, then the same account made a change to access within minutes", MITRE: []string{"T1098"}, Compliance: tPrivilege,
		On:     sensitiveActions(),
		Counts: roleChanges, CountGroup: "neodesk_role_change", Timeframe: roleThenUseWindow,
		Same: []string{"neodesk.actor.id"}, After: NoParent,
		Constants: []Constant{
			{"time frame", fmt.Sprint(roleThenUseWindow, " s"), "an account that raises a role and uses it at once, before anyone notices"},
		},
		Catches: "An account that changes a role (its own or a role's permissions) and then, within ten minutes, makes one of the changes the catalogue rates 7 or higher: an API token, two-factor sign-in turned off, advanced settings, impersonation and the like.",
		Misses:  "Wazuh can't compare two fields of different events, so a role raised by one account and used by the account it was given to is not linked; neither can it tell a raised role from a lowered one. That is left to a correlation in NeoDesk.",
	},
	{
		Offset: 905, Key: "session.outside_work_hours", Category: Session, Level: 10,
		Description: "Remote session outside working hours to a device used only in them", MITRE: []string{"T1219"}, Compliance: tSession,
		On:    []Ref{ev("session.started")},
		Lists: []ListCheck{{Field: "neodesk.device.id", List: ListWorkHours, Lookup: MatchKey}},
		Time:  workHours, After: NoParent,
		Constants: []Constant{
			{"working hours", "07:00 to 19:00", "a working day with room at both ends, on the Wazuh manager's clock and time zone"},
		},
		Catches: "A session to a device in neodesk-work-hours before 07:00 or after 19:00 on the manager's clock.",
		Misses:  "Devices not in the list (the list ships empty). The hours are the manager's local time when it processes the event, not the device's time zone.",
	},
	{
		Offset: 906, Key: "session.on_weekend", Category: Session, Level: 10,
		Description: "Remote session on a weekend to a device used only in working hours", MITRE: []string{"T1219"}, Compliance: tSession,
		On:      []Ref{ev("session.started")},
		Lists:   []ListCheck{{Field: "neodesk.device.id", List: ListWorkHours, Lookup: MatchKey}},
		Weekday: weekend, After: NoParent,
		Constants: []Constant{
			{"working days", "Monday to Friday", "Wazuh's weekday option, on the manager's clock"},
		},
		Catches: "A session to a device in neodesk-work-hours on a Saturday or Sunday on the manager's clock.",
		Misses:  "Devices not in the list, and public holidays.",
	},
	{
		Offset: 907, Key: "session.critical_device", Category: Session, Level: 8, Compliance: tSession,
		Description: "Remote session to a critical device",
		On:          []Ref{ev("session.started")},
		Lists:       []ListCheck{{Field: "neodesk.device.id", List: ListCriticalDevices, Lookup: MatchKey}},
		After:       NoParent,
		Catches:     "Every session to a device in neodesk-critical-devices, the device group the connection names.",
		Misses:      "Nothing while the list is empty. A session that also falls outside working hours raises that rule instead.",
	},
	{
		Offset: 908, Key: "session.operator_to_many_devices", Category: Session, Level: 10,
		Description: "One account started remote sessions to many devices in a row", MITRE: []string{"T1219"}, Compliance: tSession,
		On:        []Ref{ev("session.started")},
		Frequency: operatorDevices, Counts: []Ref{ev("session.started")}, Timeframe: operatorDevicesWindow,
		Same: []string{"neodesk.actor.name"}, Different: []string{"neodesk.device.id"}, After: NoParent,
		Constants: []Constant{
			{"sessions", fmt.Sprint(operatorDevices), "more devices than one support case touches"},
			{"time frame", fmt.Sprint(operatorDevicesWindow, " s"), "a sweep across devices, not a working day"},
		},
		Catches: "A stolen account going from device to device: ten session starts of one account in ten minutes.",
		Misses:  "Wazuh counts the earlier sessions that went to another device than the last one, not distinct devices: nine sessions to one device and a tenth to another raise it, and a patch day of one technician can too. Sessions without an account name aren't counted.",
	},
	{
		Offset: 909, Key: "audit.sequence_reused", Category: Admin, Level: 12,
		Description: "Two different audit entries with the same sequence number", MITRE: []string{"T1070"}, Compliance: tAuditCheck,
		On:        []Ref{ev("audit.entry"), ev("signin.succeeded"), ev("signin.failed"), ev("signin.blocked"), ev("signin.locked_out"), ev("signin.second_factor_required"), ev("signin.second_factor_failed")},
		Frequency: 2, Counts: auditChain, CountGroup: "neodesk_audit_chain", Timeframe: auditReuseWindow,
		Same: []string{"neodesk.audit.seq", "neodesk.server.url"}, Different: []string{"neodesk.audit.hash"}, After: NoParent,
		Constants: []Constant{
			{"time frame", fmt.Sprint(auditReuseWindow, " s"), "a database put back to a backup of the same working day; Wazuh keeps every audit entry of the window in memory"},
		},
		Catches: "An audit log that went backwards: entries written again under numbers Wazuh already got with other contents, after a database was put back or a chain rewritten.",
		Misses:  "Wazuh can't compare numbers, so a log that only lost entries at its end, or went back further than six hours, isn't seen. The same entry sent twice (delivery is at least once) has the same hash and doesn't count.",
	},
}

var (
	signInFailures = []Ref{evTree("signin.failed"), evTree("signin.blocked"), evTree("signin.locked_out"), evTree("signin.second_factor_failed")}
	removals       = acts("device_deleted", "devices_bulk_deleted", "device_banned", "device_delete", "device_ban", "peer_deleted", "peer_banned")
	roleChanges    = acts("role_changed", "role_permissions_changed", "user_role_changed")
	auditChain     = []Ref{evTree("audit.entry"), evTree("signin.succeeded"), evTree("signin.failed"), evTree("signin.blocked"),
		evTree("signin.locked_out"), evTree("signin.second_factor_required"), evTree("signin.second_factor_failed")}
)

// sensitiveMin is the level from which an audit action counts as a change
// to access for rule 904.
const sensitiveMin = 7

// sensitiveActions are the audit entries the catalogue rates sensitiveMin
// or higher, but the role changes themselves: what "using" a raised role
// means for rule 904.
func sensitiveActions() []Ref {
	skip := map[string]bool{}
	for _, r := range roleChanges {
		skip[r.Key] = true
	}
	var out []Ref
	for _, d := range auditRows {
		if d.level >= sensitiveMin && !skip[d.key] && (d.feeds == nil || d.feeds[0] == AuditLog) && auditType(d.key) == auditEntry {
			out = append(out, act(d.key))
		}
	}
	return out
}

// Resolve gives the offsets of the rules a list of rows has: each row
// with a rule, and with Children the rows that hang under it. Rows
// without a rule and keys without a row are left out; missing lists the
// keys without a row.
func Resolve(refs []Ref) (offsets []int, missing []Ref) {
	seen := map[int]bool{}
	add := func(o int) {
		if !seen[o] {
			seen[o] = true
			offsets = append(offsets, o)
		}
	}
	for _, ref := range refs {
		r, ok := byKey[ref.Kind][ref.Key]
		if !ok {
			missing = append(missing, ref)
			continue
		}
		if r.Parent == NoParent {
			continue
		}
		add(r.Offset)
		if ref.Children {
			for _, c := range all {
				if c.Parent == r.Offset {
					add(c.Offset)
				}
			}
		}
	}
	sort.Ints(offsets)
	return offsets, missing
}

func (c CorrelationRow) clone() CorrelationRow {
	c.MITRE = append([]string(nil), c.MITRE...)
	c.Compliance = c.Compliance.clone()
	c.Groups = append([]string(nil), c.Groups...)
	c.On = append([]Ref(nil), c.On...)
	c.Counts = append([]Ref(nil), c.Counts...)
	c.Same = append([]string(nil), c.Same...)
	c.Different = append([]string(nil), c.Different...)
	c.Patterns = append([]FieldPattern(nil), c.Patterns...)
	c.Lists = append([]ListCheck(nil), c.Lists...)
	c.Constants = append([]Constant(nil), c.Constants...)
	c.Pending = append([]Ref(nil), c.Pending...)
	seqs := make([]Sequence, len(c.Sequences))
	for i, s := range c.Sequences {
		steps := make([]Step, len(s.Steps))
		for j, st := range s.Steps {
			st.Clocks = append([]ClockCase(nil), st.Clocks...)
			steps[j] = st
		}
		s.Steps = steps
		if s.Lists != nil {
			m := map[string][]string{}
			for k, v := range s.Lists {
				m[k] = append([]string{}, v...) // an empty list stays empty, not left alone
			}
			s.Lists = m
		}
		seqs[i] = s
	}
	c.Sequences = seqs
	return c
}

// Correlations returns the correlation rules in offset order, as copies,
// with their groups, pending rows and sequences filled in.
func Correlations() []CorrelationRow {
	out := make([]CorrelationRow, len(correlations))
	for i, c := range correlations {
		out[i] = c.clone()
	}
	return out
}

// correlations are correlationRows completed by buildCorrelations.
var correlations = buildCorrelations()

func buildCorrelations() []CorrelationRow {
	out := make([]CorrelationRow, len(correlationRows))
	for i, c := range correlationRows {
		c = c.clone()
		c.Groups = append([]string{"neodesk", "neodesk_" + string(c.Category)}, c.Groups...)
		_, m1 := Resolve(c.On)
		_, m2 := Resolve(c.Counts)
		c.Pending = append(m1, m2...)
		if c.Active() {
			c.Sequences = sequencesOf(c)
		}
		out[i] = c
	}
	return out
}

// addCountGroups puts each correlation's CountGroup on the rows it
// counts, so Wazuh's if_matched_group finds them. Called by build.
func addCountGroups(rows []Row) {
	for _, c := range correlationRows {
		if c.CountGroup == "" {
			continue
		}
		counted := map[string]bool{}
		for _, ref := range c.Counts {
			counted[string(ref.Kind)+" "+ref.Key] = true
		}
		parents := map[int]bool{}
		for _, r := range rows {
			if counted[string(r.Kind)+" "+r.Key] {
				for _, ref := range c.Counts {
					if ref.Kind == r.Kind && ref.Key == r.Key && ref.Children {
						parents[r.Offset] = true
					}
				}
			}
		}
		for i, r := range rows {
			if !counted[string(r.Kind)+" "+r.Key] && !parents[r.Parent] {
				continue
			}
			if !contains(r.Groups, c.CountGroup) {
				rows[i].Groups = append(rows[i].Groups, c.CountGroup)
			}
		}
	}
}

// with returns an event line with fields set: a path to a value, nil
// removes it. Missing objects on the way are made.
func with(line []byte, set map[string]any) []byte {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		panic(err)
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, path := range keys {
		parts := strings.Split(path, ".")
		obj := m
		for _, p := range parts[:len(parts)-1] {
			next, ok := obj[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				obj[p] = next
			}
			obj = next
		}
		if set[path] == nil {
			delete(obj, parts[len(parts)-1])
		} else {
			obj[parts[len(parts)-1]] = set[path]
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// rowSample is the sample of a row with fields set, and the row's offset.
func rowSample(kind Kind, key string, set map[string]any) ([]byte, int) {
	r, ok := byKey[kind][key]
	if !ok {
		panic("catalogue: no row " + string(kind) + " " + key)
	}
	return with(Sample(r), set), r.Offset
}

// step is a step that raises the row's own rule, or the correlation rule
// at offset when it is not NoParent.
func step(kind Kind, key string, set map[string]any, offset int) Step {
	e, own := rowSample(kind, key, set)
	if offset == NoParent {
		offset = own
	}
	return Step{Event: e, Offset: offset}
}

func repeat(n int, f func(i int) Step) []Step {
	out := make([]Step, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

// ip is an address of the documentation range 203.0.113.0/24.
func ip(n int) string { return fmt.Sprintf("203.0.113.%d", n) }

// sequencesOf are the test cases of an active correlation rule: one that
// fires, and the near misses that must not.
func sequencesOf(c CorrelationRow) []Sequence {
	none := NoParent
	switch c.Offset {
	case 900:
		fail := func(addr string, fires bool) func(int) Step {
			return func(i int) Step {
				key := []string{"login_failed", "api_login_failed", "totp_failed", "api_login_blocked"}[i%4]
				if fires && i == failedSignIns-1 {
					return step(AuditAction, key, map[string]any{"neodesk.actor.ip": addr}, c.Offset)
				}
				return step(AuditAction, key, map[string]any{"neodesk.actor.ip": addr}, none)
			}
		}
		return []Sequence{
			{Name: "failed sign-ins from one address", Fires: true, Steps: repeat(failedSignIns, fail(ip(10), true))},
			{Name: "one failed sign-in short", Steps: repeat(failedSignIns-1, fail(ip(11), false))},
			{Name: "as many failed sign-ins from different addresses", Steps: repeat(failedSignIns, func(i int) Step {
				return fail(ip(20+i), false)(i)
			})},
		}
	case 901:
		failures := func(addr string, n int) []Step {
			return repeat(n, func(i int) Step {
				if i == failedSignIns-1 {
					return step(AuditAction, "login_failed", map[string]any{"neodesk.actor.ip": addr}, 900)
				}
				return step(AuditAction, "login_failed", map[string]any{"neodesk.actor.ip": addr}, none)
			})
		}
		success := func(addr string, offset int) Step {
			return step(AuditAction, "login", map[string]any{"neodesk.actor.ip": addr}, offset)
		}
		return []Sequence{
			{Name: "a sign-in after failed sign-ins from the same address", Fires: true,
				Steps: append(failures(ip(30), failedSignIns), success(ip(30), c.Offset))},
			{Name: "a sign-in after one failed sign-in too few", Steps: append(failures(ip(31), failedSignIns-1), success(ip(31), none))},
			{Name: "a sign-in from another address than the failed ones", Steps: append(failures(ip(32), failedSignIns), success(ip(33), none))},
		}
	case 902:
		removal := func(actor func(i int) string, fires bool) func(int) Step {
			return func(i int) Step {
				key := []string{"device_deleted", "device_banned", "devices_bulk_deleted"}[i%3]
				set := map[string]any{"neodesk.actor.id": actor(i), "neodesk.actor.ip": ip(40)}
				if fires && i == removedDevices-1 {
					return step(AuditAction, key, set, c.Offset)
				}
				return step(AuditAction, key, set, none)
			}
		}
		one := func(int) string { return "41" }
		return []Sequence{
			{Name: "devices deleted and banned by one account", Fires: true, Steps: repeat(removedDevices, removal(one, true))},
			{Name: "one removal short", Steps: repeat(removedDevices-1, removal(one, false))},
			{Name: "as many removals by different accounts", Steps: repeat(removedDevices, removal(func(i int) string { return fmt.Sprint(50 + i) }, false))},
		}
	case 903:
		task := func(actor string, devices int, offset int) Step {
			return step(Event, "fleet.task_started", map[string]any{"neodesk.actor.id": actor, "neodesk.task.device_count": devices}, offset)
		}
		known := map[string][]string{ListOperators: {ListMaintained, "72:kim"}}
		return []Sequence{
			{Name: "a large task by an account not in the list", Fires: true, Lists: known, Steps: []Step{task("71", 50, c.Offset)}},
			{Name: "a task for one device too few", Lists: known, Steps: []Step{task("71", 49, none)}},
			{Name: "a large task by an account in the list", Lists: known, Steps: []Step{task("72", 500, none)}},
			{Name: "a large task while NeoDesk doesn't keep the list", Lists: map[string][]string{ListOperators: {}}, Steps: []Step{task("71", 500, none)}},
		}
	case 904:
		role := func(actor string) Step {
			return step(AuditAction, "user_role_changed", map[string]any{"neodesk.actor.id": actor}, none)
		}
		token := func(actor string, offset int) Step {
			return step(AuditAction, "api_token_created", map[string]any{"neodesk.actor.id": actor}, offset)
		}
		return []Sequence{
			{Name: "a role changed, then an API token made by the same account", Fires: true, Steps: []Step{role("61"), token("61", c.Offset)}},
			{Name: "a role changed, then an API token made by another account", Steps: []Step{role("62"), token("63", none)}},
			{Name: "an API token without a role change before", Steps: []Step{token("64", none)}},
			{Name: "a role changed, then a routine change by the same account", Steps: []Step{role("65"),
				step(AuditAction, "address_book_created", map[string]any{"neodesk.actor.id": "65"}, none)}},
		}
	case 905, 906:
		session := func(device string) Step {
			return step(Event, "session.started", map[string]any{"neodesk.device.id": device, "neodesk.actor.name": "vector-hours"}, none)
		}
		// A session at night on a weekend raises 905: of two rules of
		// the same level, Wazuh tries the one loaded first
		listed := session(seqWorkHours)
		listed.Clocks = []ClockCase{{Clock: "time " + workHours, Offset: 905}, {Clock: "weekday " + weekend, Offset: 906}}
		hours := map[string][]string{ListWorkHours: {seqWorkHours + ":Front desk"}}
		return []Sequence{
			{Name: "a session to a device of the list, by the manager's clock", Fires: true, Lists: hours, Steps: []Step{listed}},
			{Name: "a session to a device not in the list", Lists: hours, Steps: []Step{session(seqOther)}},
			{Name: "a session while the list is empty", Lists: map[string][]string{ListWorkHours: {}}, Steps: []Step{session(seqWorkHours)}},
		}
	case 907:
		session := func(device string, offset int) Step {
			return step(Event, "session.started", map[string]any{"neodesk.device.id": device, "neodesk.actor.name": "vector-critical"}, offset)
		}
		return []Sequence{
			{Name: "a session to a critical device", Fires: true,
				Lists: map[string][]string{ListCriticalDevices: {seqCritical + ":Domain controller"}, ListWorkHours: {}},
				Steps: []Step{session(seqCritical, c.Offset)}},
			{Name: "a session to a device not in the list", Lists: map[string][]string{ListCriticalDevices: {seqCritical + ":Domain controller"}},
				Steps: []Step{session(seqOther, none)}},
			{Name: "a session while the list is empty", Lists: map[string][]string{ListCriticalDevices: {}}, Steps: []Step{session(seqCritical, none)}},
		}
	case 908:
		session := func(name string, device string, offset int) Step {
			return step(Event, "session.started", map[string]any{"neodesk.device.id": device, "neodesk.actor.name": name}, offset)
		}
		sweep := func(name func(i int) string, device func(i int) string, fires bool, n int) []Step {
			return repeat(n, func(i int) Step {
				if fires && i == n-1 {
					return session(name(i), device(i), c.Offset)
				}
				return session(name(i), device(i), none)
			})
		}
		olga := func(int) string { return "vector-sweep" }
		devices := func(i int) string { return fmt.Sprintf("10000%04d", i) }
		return []Sequence{
			{Name: "sessions of one account to many devices", Fires: true, Steps: sweep(olga, devices, true, operatorDevices)},
			{Name: "one session short", Steps: sweep(olga, devices, false, operatorDevices-1)},
			{Name: "as many sessions by different accounts", Steps: sweep(func(i int) string { return fmt.Sprint("vector-sweep-", i) }, devices, false, operatorDevices)},
			{Name: "as many sessions of one account to one device", Steps: sweep(olga, func(int) string { return "100009999" }, false, operatorDevices)},
		}
	case 909:
		entry := func(seq int, hash, server string, offset int) Step {
			return step(AuditAction, "audit_log_exported", map[string]any{"neodesk.audit.seq": seq,
				"neodesk.audit.hash": strings.Repeat(hash, 32), "neodesk.server.url": server}, offset)
		}
		a, b := "https://desk.example.com", "https://desk2.example.com"
		return []Sequence{
			{Name: "the same sequence number with another hash", Fires: true,
				Steps: []Step{entry(9001, "a1", a, none), entry(9002, "a2", a, none), entry(9001, "b1", a, c.Offset)}},
			{Name: "the same entry sent twice", Steps: []Step{entry(9101, "c1", a, none), entry(9101, "c1", a, none)}},
			{Name: "the same sequence number from another server", Steps: []Step{entry(9201, "d1", a, none), entry(9201, "d2", b, none)}},
		}
	}
	return nil
}
