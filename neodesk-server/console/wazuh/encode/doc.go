// Package encode turns an event of NeoDesk's queue into the one JSON line
// Wazuh gets, and writes such lines to the file a Wazuh agent reads.
//
// # The line
//
// Encode takes an integrations.Event and an Input: what the target knows
// beyond the event (the server's name, address, version and instance, the
// organization's name, the device's OS, address and linked Wazuh agent,
// and the custom device fields when the target sends them). It returns
// one line in the form of package catalogue's field table, without the
// newline, or an error that says why not.
//
// Every line passes catalogue.Check before Encode returns it. A line that
// fails is the encoder's own bug: Encode returns ErrOwnBug with the
// field's path instead and counts it (CheckFailures). Other refusals are
// ErrRefused (an unknown type or source, no id, no time, an audit entry
// without its action, a line that stays too long) and *LoopError.
//
// The blocks of each event type come from what its producer puts into
// Event.Data (mappers.go names the producer of each). The event block is
// the same for all:
//
//   - type and id are the event's; time is OccurredAt in UTC with
//     milliseconds.
//   - action is the audit action for audit.entry and signin.* events,
//     otherwise the type with an underscore for the dot.
//   - category is the action's own row's category for audit entries and
//     sign-ins, otherwise the type's. An action the catalogue doesn't know
//     (a newer server, an older content pack) still goes out with its
//     type's category and reaches its type's rule.
//   - severity is the event's own where it has one (alert.raised and
//     workflow.alert: the alert's; alert.summary: the highest of its
//     alerts'), otherwise catalogue.Severity of the row's level. An
//     acknowledgement keeps its row's level and carries the alert's
//     severity in alert.severity only.
//   - outcome is catalogue.Outcome; origin is server.
//   - subject is the event's, or the row's description where the event
//     has none or only repeats the action (audit entries and sign-ins).
//
// Values: everything is a string except the field table's numbers. A
// boolean becomes yes or no. A value that is empty or only white space
// is left out, and so is a block left empty. A number that isn't known or
// isn't whole is left out, never written as 0; a number given as text
// ("754") is read. Bytes that are not UTF-8 become U+FFFD and control
// characters a space, except line feed and tab, which the JSON escapes:
// Wazuh drops a line with a raw NUL and cuts a value at an escaped one.
//
// Keys go out in the field table's order and custom device fields by
// key, so the same event always gives the same bytes; the content pack's
// vectors and the loopback check compare lines.
//
// Custom device fields are off unless the target switches them on
// (Input.SendFields). The wiring takes them from
// integrations.Service.FieldsFor, which applies the organization rules
// and never returns a restricted field; the encoder keeps only keys of the
// catalogue's form and values that are text, numbers or yes and no.
//
// # Size
//
// A line stays under catalogue.MaxLine bytes. When it would not, it is
// marked event.truncated yes and texts are cut on a character boundary,
// with an ellipsis at the end, in this order until the line fits:
//
//  1. audit.details, event.message, alert.message: cut as far as needed,
//     to nothing if it has to be;
//  2. the custom device fields, by key, the same way;
//  3. ticket.title, event.subject, event.reason, alert.rule_name,
//     task.name, file.path, file.name, actor.user_agent,
//     actor.full_name, session.from_name, target_user.name, org.name,
//     the same way;
//  4. every other text, in the field table's order, down to 256 bytes
//     and never left out: ids, names, addresses, links.
//
// The event's id, type, category, action and time, the audit action and
// the two hashes, the numbers and the fields with a fixed list of values
// are never cut. An event that is too long with only those is refused.
//
// # Where an event came from
//
// Event.Source is "" for NeoDesk's own events and integrations.SourceWazuh
// for what NeoDesk made of data from Wazuh (part B of the plan, a Wazuh
// alert raised as a NeoDesk alert). Encode refuses such an event with a
// *LoopError (errors.Is ErrLoop), so nothing goes back to Wazuh. The
// refusal is final: the same event is refused every time.
//
// # A new event type
//
// TestEveryTypeHasAMapping fails for a type of integrations.Types that
// mappers lacks. Add a line to mappers (mappers.go) with a function that
// writes the type's blocks from its Data, add the producer's event to
// producerEvents (producers_test.go), and run the package's tests: the
// line must reach the type's row (TestEveryEventReachesItsRule) and have
// the fields of the catalogue's sample (TestLinesHaveTheSamplesFields). A
// field the table doesn't have goes into the catalogue first.
//
// # The file
//
// FileWriter appends lines to <data dir>/wazuh/neodesk.json, one per
// line, for the Wazuh agent on the server's host. Write returns how many
// lines are on disk; the ordered sink retries the rest.
//
//   - Durable: each Write ends with fsync, so a line Write counted is on
//     disk. The sink hands over up to 200 events a round, which costs one
//     fsync; at 100 events a second that are emitted one by one it is 100
//     fsyncs a second, well under a millisecond each on an SSD, so the
//     cost is the disk's flush time and a disk that can't keep up makes
//     the batches larger.
//   - Exactly one line each: a line that is empty, holds a line break or
//     is catalogue.MaxLine bytes or longer is refused (ErrNotOneLine)
//     after the lines before it.
//   - Failures: a write or fsync that fails (a full disk) is taken back by
//     cutting the file to its last confirmed line, and the error goes to
//     the sink. If even that fails, the next Write cuts it first. A half
//     line at the end of the file when the writer starts (a crash) is cut
//     off: it was never confirmed.
//   - A file someone deleted or replaced is let go: the next Write opens
//     the path again, creating it when missing.
//   - Files and folder: 0640 and 0750, with the group FileOptions.Group
//     when it is set (the group of the Wazuh agent's user), so the agent
//     reads and nobody else writes. A file found with other modes
//     gets these.
//   - One writer per file in a process (ErrInUse). In a cluster one
//     instance writes, under the lease wazuh-file.
//
// Rotation: at 50 MB the file is renamed to neodesk.json.1 (the older
// ones one number up, five kept) and a new one is opened. Wazuh 4.14.11's
// logcollector, measured: it reads the renamed file to its end through
// the handle it holds, then opens the path again and reads the new file
// from its start, so nothing is lost or read twice. A second rename
// before it opened the new file makes it skip that file entirely, so a
// file is never rotated before it is five minutes old (FileOptions.MinAge)
// and grows past 50 MB meanwhile. Never copy and truncate the file, and
// never point the agent at neodesk.json* (it would read the rotated files
// again).
//
// Rate: logcollector queues 1024 lines per file; a file that grows by
// more between two reads loses lines ("message queue is full"), and the
// agent sends 500 events a second by default. The writer writes at most
// 200 lines a second with bursts of 500 (FileOptions.Rate and Burst).
// 100 lines a second arrived complete in the measurement, a burst of 3000
// didn't.
//
// The agent's ossec.conf (or the agent group's agent.conf):
//
//	<localfile>
//	  <log_format>json</log_format>
//	  <location>/var/lib/neodesk/wazuh/neodesk.json</location>
//	</localfile>
//
// with the server's data folder (DATA_DIR) in place of
// /var/lib/neodesk, and the agent's user in the file's group.
package encode
