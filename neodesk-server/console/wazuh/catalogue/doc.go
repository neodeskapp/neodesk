// Package catalogue lists everything NeoDesk sends to Wazuh: a row per
// event type of the event queue and per audit action, and the field table
// of the event. The content pack (decoders, rules, lists), the docs
// tables and the logtest vectors are generated from it, so a new event
// type or audit action can't ship without its Wazuh rule.
//
// The package imports nothing from the console, so the event queue, the
// pack generator and the docs generator can all import it. Its tests read
// the console's sources to hold it to them.
//
// # Rows
//
// A row has its rule id as an offset from the pack's base (DefaultBase,
// 117000, or what the export is given), a category, a Wazuh level, a
// description, MITRE ATT&CK techniques, compliance tags, Wazuh groups and
// a sample event (Sample). Rows of audit actions hang under the rule of
// the event type the entry goes out as (audit.entry or a signin.* type)
// and match on neodesk.audit.action.
//
// Levels: 3 for routine work; 4 for routine work that failed or that
// touches monitoring, backups or recordings (an alert rule paused, a
// backup deleted, a recording watched); 5 to 8 for changes to access (8
// for the strongest: two factor taken off by an admin, a backup
// restored); 10 and up for detections. MITRE techniques only on rows
// that describe something suspicious, at level 8 and up, so Wazuh's MITRE
// view isn't filled with normal support work.
//
// # Rule ids
//
// The offsets are cut into blocks (Blocks): 0 to 49 for the root rule and
// the category rules, 50 to 199 for event types, 200 to 899 for audit
// actions, 900 to 999 for correlation rules. An offset is given once and
// never again: people write their own rules on top of ours, so an id must
// mean the same in every release. testdata/rule-ids.tsv records every
// offset ever given; TestRuleIDsAreGivenOnce compares the rows with it.
//
// # Adding a row
//
// For a new event type in integrations or a new audit action, the tests
// fail and name what is missing. Then:
//
//  1. Add a line at the end of eventRows (events.go) or auditRows
//     (audit.go) with the next free offset of its block, which the
//     failing test names: row(<offset>, "new_action", Admin, 3, tNone,
//     "What happened"). An audit action goes in as the code writes it,
//     with a dot where it has one.
//  2. Pick the level and the set of compliance tags (compliance.go) by
//     what the action does, as the rows around it do.
//  3. Run go test ./console/wazuh/catalogue/ -run TestRuleIDsAreGivenOnce
//     -update, which appends the new offsets to testdata/rule-ids.tsv.
//  4. Run the package's tests.
//
// A new event type whose events carry a block the sample doesn't fill
// gets a case in Sample. A new field goes at the end of its block in the
// field table (fields.go) with its type for ever.
//
// When an event type or audit action is gone, TestNoRowForWhatIsGone
// fails: delete its row and mark its line in testdata/rule-ids.tsv
// retired, so the offset stays taken.
//
// # Walking the catalogue
//
// Rows, Categories, Blocks, Fields and Vectors return copies in a fixed
// order (rule id order, table order), for generators that write files
// from them.
package catalogue
