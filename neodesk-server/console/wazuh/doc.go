// Package wazuh and the packages below it are how NeoDesk sends its
// events to Wazuh and reads alerts, agents and device state from it: the
// connections to Wazuh servers, a client per Wazuh version, the event
// target, the content pack and its installer, the agent sync and the
// alert poller. NeoDesk is the active side in both directions: Wazuh gets
// an API user with a narrow role and a read-only indexer user, and never
// calls NeoDesk.
//
// Package catalogue lists every event type and audit action with its
// Wazuh rule id offset, level, MITRE techniques, compliance tags and a
// sample, and the field table of the event NeoDesk sends. The content
// pack, the docs tables and the logtest vectors are generated from it.
//
// Only a version's client names a Wazuh endpoint or index, so Wazuh 5.0
// needs a second client and a second content pack, not a new design.
//
// # Connections
//
// A connection (store.go, table wazuh_connections) is one Wazuh server:
// its API address, user and password, its indexer's address, user and
// password, the CA certificates both are checked against, the dashboard's
// address for links, the lowest alert level that is read, the switches of
// what is kept in sync, what the last test found, and the objects its
// setup made in Wazuh. It belongs to the whole server or to one
// organization, fixed when it is made. A connection whose organization is
// missing refuses every use at once and is deleted after a day of absence
// without a break (Service.Run), so a restore that fills the tables in
// stages costs nobody their connections. A new address needs the login
// for it in the same change, and is refused while that side owns objects
// in Wazuh. The passwords are
// sealed with the integrations' Box, answered masked, and a mask sent
// back keeps the stored value. Every write names the revision it read, so
// a write from an older read changes nothing.
//
// # Clients
//
// Client is what NeoDesk asks of a Wazuh server; v4.go is the Client for
// Wazuh 4.x and the only file that names a 4.x endpoint, index, error
// number or version rule. Every request goes through the integrations'
// Guard with the connection's CA certificates, over https, and follows no
// redirect. Errors are NeoDesk's own sentences with the HTTP status and
// Wazuh's error number: nothing Wazuh or its indexer wrote as text reaches
// an answer, a stored test result, a log line or the audit log. An answer
// in which Wazuh did only part of the work is an error unless the caller
// handles parts.
//
// Every request also takes a token from the connection's bucket
// (bucket.go), 30 a minute unless the connection says otherwise: Wazuh
// blocks every API user for the rest of the minute once all of them
// together pass its limit. A 429 closes the bucket until Wazuh's minute is
// over. The bucket lives in one process, so a NeoDesk cluster of N
// instances can send up to N times the budget from interactive requests;
// the later parts poll under one lease.
//
// API tokens are kept by address, user and a revision of the passwords,
// and one sign-in per key runs at a time. A test and a setup sign in with
// tokens of their own.
//
// # Test and setup
//
// The connection test (check.go) runs stage by stage: the API is
// reachable, its certificate is trusted, the user signs in, the version is
// supported (a version older than the oldest one CI tests is a warning), the user holds each permission of the role the client names
// and is denied none of them on a narrower resource; then the same for the
// indexer, and that each index pattern NeoDesk reads is readable. It names
// every missing permission and every unreadable index pattern. Its
// findings are kept only when the connection is as the test found it.
//
// The setup (setup.go) makes NeoDesk's users from an admin login that is
// used once and never stored, not even its name: on the API the policies,
// the role and the user, on the indexer the role, the user and the role
// mapping, all named neodesk-<suffix> with a random suffix of 16 hex
// digits of the connection's own. It records what it made, on the API by
// name and Wazuh id; the indexer gives its objects no ids, so there the
// objects of its random name are its own. A later setup repairs exactly
// that, and takes policies and roles off its own role and user that it
// didn't put there; an object of one of those names that it did not make
// stops it before its first write (a first setup picks another suffix).
// One setup per connection runs at a time across a cluster (a claim with
// a token, ending by the database's clock). Before each change in Wazuh
// it saves what it is about to do (the object and the new password as
// pending) and promotes it once Wazuh confirmed, so a setup that stops
// half way loses nothing: the next one tries the pending password and
// adopts the pending object. A cancelled request doesn't stop it. Deleting a connection with an admin login removes
// exactly the recorded objects; without one they stay and are named.
//
// The API role reads and deletes only the content pack's own rule and
// decoder files (rule:file:0011-neodesk_rules.xml and the like) and reads
// its lists; it deletes no list. It has manager:restart only for Wazuh
// 4.13 and later, where reloading analysisd needs it: a setup builds the
// role for the version the last test found, and takes the action away on
// an older manager. Uploading can't be narrowed in Wazuh and
// lets a user create a file of any name but not replace one. The test
// warns (api.role_scope) when the role still allows those actions on
// every file, as the role of an older setup does; a repeated setup
// narrows it.
//
// # The content pack
//
// The server ships the pack it was built with: pack.Generate builds it
// from the compiled-in catalogue for the connection's rule id base
// (pack_base_rule_id, 117000 unless set), byte for byte the files of
// contrib/wazuh/pack at the default base. StartPackInstall and
// StartPackUninstall (packinstall.go) start a run that works in the
// server on a context of its own and answer at once; the run keeps its
// own record (pack_run), which the status shows with its stage and, once
// it ended, its result. Progress writes touch that record only, never the
// settings revision; the run's end is one terminal write of what the
// manager runs, the run's end and the snapshot's removal. The run writes
// its audit entry itself, as the person who started it, once per run id
// (pack_audit names the last run audited; the recovery job writes an
// entry still owed). A progress write takes a runInWork, which has no
// end: only the terminal write can say that a run ended, and a terminal
// write whose answer got lost is read back before anything is undone.
// One run works at a time on a NeoDesk installation, held by a database
// lease (wazuh_pack_lease) whatever the connections' addresses, and none
// starts while a run on any connection left files to put back or an
// audit entry to write. A request that changes the manager goes out only
// while the lease was confirmed recently enough that the request ends
// before the lease can run out (packTiming); the recovery job takes the
// lease only a margin after it ran out. A connection with a run in work,
// or files still to put back, can't be deleted, pointed elsewhere or set
// up again (each checks in its own write), and outlives its organization
// until the recovery job put the files back. A manager that runs as a
// cluster is refused (#916).
//
// Ownership is by name, like a package's files: the rule and decoder
// files under the pack's names are NeoDesk's when they start with the
// generator's header, and an update replaces them (edits in them are
// lost). A file of such a name without the header refuses the run and is
// named, and a removal that finds one removes nothing. Lists are the
// admin's: NeoDesk creates one only where the
// manager has none, with an upload that never overwrites, and never
// changes or removes one. NeoDesk never writes the manager's ossec.conf: a
// rule file that uses a CDB list the manager doesn't declare is left out
// (one already there stays as it is), and the install ends partial with
// the <list> lines the admin adds.
//
// Before its first write a run saves one snapshot, sealed with the
// integrations' Box: each rule or decoder file it replaces or removes,
// with its text or as absent. Then it uploads, reads back, validates and
// runs a spot check through logtest (a new session reads the files from
// disk), and only then reloads analysisd. A failure before the reload
// puts the snapshot back and the running ruleset was never touched; a
// failed reload puts it back and reloads again. The snapshot goes only
// after the configuration validated with the files of before, and from
// 4.13 after a reload that answered without error. Putting back leaves a
// file that has no pack header now, and keeps the snapshot. Putting back is by name
// and idempotent, so a run that stopped anywhere goes forward to the
// files of before: the recovery job (RunPackRecovery) takes the lease
// once the stopped run's ran out, puts the snapshot back, validates,
// reloads on 4.13 and later, ends the run and writes its audit entry. A
// snapshot that can't be put back stays, and the run says what to do by
// hand. NeoDesk never restarts a manager: before 4.13 a run ends
// restart_needed with the command for the admin, and the status shows the
// change loaded once analysisd started after the run's last write. A new
// warning 7617, 7619, 7616, 7612 or 1103 fails a change, except a pack
// rule whose stock parent the manager lacks (7617 and 7619 for an endpoint
// rule): Wazuh leaves that rule out and the run lists it. Wazuh's own text
// is never kept: a stage has NeoDesk's words, Wazuh's numbers and the
// pack's own names, and points to the manager's log.
//
// # Agents, links and kept fields
//
// The agent sync (agents_sync.go, tables in agents_store.go) reads each
// connection's agents every 5 minutes and links them to devices
// (links.go): by the device's own report, NeoDesk's registration or the
// label neodesk.device_id, otherwise by a suggestion a person confirms.
// coverage.go counts devices without an agent and agents without a
// device. On request a connection keeps device fields with its agents'
// state (fields.go), which people can't change while it keeps them.
//
// # Alerts
//
// The alert import (alerts_poll.go, tables in alerts_store.go) reads the
// alerts of a connection's indexer every 15 seconds once someone switches
// it on (sync_alerts; off on a new connection): level min_level or higher,
// only of the connection's own manager or cluster (W73), in the order
// time, manager, alert id with search_after, from the last alert read,
// under the lease wazuh-sync and the claim of its sync, like the agent
// sync. A page and the cursor's move are one transaction that holds only
// while the poll still holds its claim and the cursor is where it read
// it. Sweeps, one after the other, reread from the start of the previous
// sweep minus the reach for what the indexer took in late; the key of
// every alert read (connection, feed, manager, alert id) is kept 26 hours
// and while a sweep still needs it, so reading an alert again changes
// nothing. A storm of one rule on one agent is one row with a count.
// Every member of an alert is checked and bounded (alerts_clean.go): an
// indexer can answer anything. Alerts about events NeoDesk sent to Wazuh
// are kept and marked (about_neodesk); those about this installation's
// own events never raise, others only through a rule that asks for them.
// The rows waiting for the alert rules go to the AlertRaiser (the alerts
// engine) after each poll. The poller takes a quarter of the connection's
// budget; it falls behind when there are more alerts and catches up, and
// neodesk_wazuh_alert_lag_seconds and
// neodesk_wazuh_alert_reread_lag_seconds say by how much. Rows are kept
// keep_days (30), at most MaxAlertRows a connection.
package wazuh
