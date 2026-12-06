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
// The API role reads and deletes only the content pack's own files
// (rule:file:0011-neodesk_rules.xml and the like); uploading can't be
// narrowed in Wazuh and lets a user create a file of any name but not
// replace one. The test warns (api.role_scope) when the role still allows
// those actions on every file, as the role of an older setup does.
//
// # The content pack
//
// The server ships the pack it was built with: pack.Generate builds it
// from the compiled-in catalogue for the connection's rule id base
// (pack_base_rule_id, 117000 unless set), byte for byte the files of
// contrib/wazuh/pack at the default base. InstallPack (packinstall.go)
// installs or updates it through the API in stages a person can read.
//
// Ownership is by hash. NeoDesk records the hash of every file it writes
// (PackState.Installed) and replaces or removes only files that still
// have those bytes. A file under the pack's names that it didn't write is
// taken over only when it holds the bytes of the pack this server ships,
// or when the install names its hash (adopt); anything else refuses the
// install. A list is uploaded only where the manager has none: its
// contents are the site's.
//
// NeoDesk never writes the manager's ossec.conf. A rule file that uses a
// CDB list the manager doesn't declare is left out (one already there
// stays), and the install ends partial with the <list> lines the admin
// adds; the next install completes it.
//
// Every write goes into a journal (PackState.Journal) before it is made:
// the hash before and after, and the previous bytes only of a file it
// overwrites or deletes. Undoing a change, after a failure or for a run
// that stopped half way, restores a file only where the manager still has
// what NeoDesk wrote; a file someone changed meanwhile is a conflict,
// named and left alone. The stages after the writes: read back, validate,
// a spot check through logtest in one session (a new session loads the
// files as they are on disk, before any reload), then analysisd's reload,
// or on Wazuh before 4.13 a stop until a second call confirms the restart
// by the change's restart id. The confirmation is saved as used before
// Wazuh is asked; whether the manager restarted is read from analysisd's
// start, and the change is recorded only after logtest confirms it. A new
// warning 7617, 7619, 7616, 7612 or 1103 fails a change. Wazuh's own text
// is never kept: a stage has NeoDesk's words, Wazuh's error number and
// points to the manager's log.
//
// The final save records the installed pack, the run and the journal's
// end at once; undoing and the end of a run work on a context of their
// own. Install, removal, restart and the setup hold the same claim, one
// unfinished change per manager across connections (by API address), and
// the status names the running operation and its stage.
package wazuh
