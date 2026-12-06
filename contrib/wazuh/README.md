# Rules and a decoder for Wazuh 4.x

This folder has rules and a decoder for the events NeoDesk sends to Wazuh,
and a script that installs them on a Wazuh manager. With them, every
NeoDesk event (a remote session, a sign-in, a changed role, an audit log
entry) becomes a Wazuh alert with its own rule id, a level, groups,
compliance tags and, for what looks like an attack, a MITRE ATT&CK
technique.

The pack is for Wazuh 4.x. It is tested with Wazuh 4.10.5 and 4.14.11:
CI checks every rule on both. Older versions are not supported.

## Files

| File | What it is | Where it goes |
|---|---|---|
| `pack/0011-neodesk_rules.xml` | The rules | `/var/ossec/etc/rules/` |
| `pack/0011-neodesk_decoders.xml` | A decoder for events that arrive over syslog | `/var/ossec/etc/decoders/` |
| `pack/neodesk_vectors.jsonl` | Test events, one per line, with the rule each must raise | stays here |
| `pack/manifest.json` | Pack version, rule ids, minimum Wazuh version, the files' hashes | stays here |
| `install.sh` | Installs, updates and removes the pack | run on the manager |
| `neodesk_pack.py` | Does the work of `install.sh` with Wazuh's own Python; also sends the test events through logtest on its own | stays here |

The names start with 0011 because Wazuh loads its own rule files and
yours sorted together by name, and a rule can only hang on a rule loaded
before it: 0011 comes right after Wazuh's rule templates and before your
files, such as `local_rules.xml`.

The files in `pack/` are generated from NeoDesk's list of events. Don't
edit them: an update replaces them. The NeoDesk server writes the same
files for its own version:

```sh
neodesk-server wazuh pack export --out neodesk-wazuh-pack
```

## How the events reach Wazuh

NeoDesk sends each event as one line of JSON that starts with
`{"integration":"neodesk","neodesk":{...}}`. Wazuh shows the fields under
`data.neodesk.*`. Any of these ways works with the pack:

- A Wazuh agent reads a file of these lines (`<localfile>` with
  `<log_format>json</log_format>`).
- NeoDesk posts the lines to Wazuh's API (`POST /events`).
- NeoDesk sends them to the manager's syslog receiver with an RFC 3164
  header and the program name `neodesk`, one event per line. Wazuh's own
  JSON decoder doesn't take such a line, so the pack brings a decoder for
  it: `neodesk` matches the program name, and its child `neodesk-json`
  decodes the JSON. Alerts name the decoder `neodesk`. A decoder of yours
  for other lines of that program can be another child of `neodesk`; it
  doesn't stop the JSON decoding.

## Install

On the Wazuh manager, as root, with Bash:

```sh
sudo bash install.sh
```

The script:

1. Checks the pack against its manifest and the Wazuh version.
2. Copies `0011-neodesk_rules.xml` and `0011-neodesk_decoders.xml` into
   `/var/ossec/etc/rules` and `/var/ossec/etc/decoders`.
3. Checks the configuration with `wazuh-analysisd -t`, before and after.
   A new warning that Wazuh drops a rule because its parent is missing, or
   skips one because its id is taken, fails the install, also when the
   rule is yours.
4. Sends every test event through Wazuh's logtest, once as a JSON line and
   once as a syslog line, and checks the rule id, level, groups and
   decoder of each. Where a rule of yours in `etc/rules` hangs on the
   expected rule and answers instead, the script lists it and counts it as
   passed. It doesn't look for your rules in other folders: such a rule
   that answers instead fails the check, and the previous files stay.
5. Has the manager load the new rules: Wazuh 4.13 and later reload them
   without a restart; older versions need a restart of the manager, which
   the script asks for first (`--yes` skips the question, `--no-reload`
   leaves it to you, `--restart` restarts also on 4.13 and later).

When a step fails, the script puts the previous files and its record back
and has the manager load them again.

Members of the `wazuh` group can change every rule and decoder of the
manager anyway, so the script doesn't protect `etc/rules` and
`etc/decoders` from them. What it promises, running as root: it writes and
deletes only in those two folders and in `/var/ossec/var/neodesk-pack`,
follows no link, and replaces or removes a file only when its record of
the last install names that file with its hash.

So a file under one of the pack's names that the record doesn't confirm
(someone else's, or the pack's but edited since) stops the install and the
removal, and the message names it: move it away, or put back the pack's
file. The record and the lock live in `/var/ossec/var/neodesk-pack`, which
must belong to root and not be writable by others. The rule ids stay
where they were installed: to install a pack exported with another
`--base`, remove the installed one first. One run at a time.

To install a pack the server exported, name its folder:
`sudo bash install.sh --pack /path/to/neodesk-wazuh-pack`.

On a cluster, install on the master, which copies the files to the
workers. Workers of Wazuh 4.13 and later reload the rules after that copy;
on older versions, restart the workers as well.

By hand, without the script:

```sh
sudo install -m 0660 -o wazuh -g wazuh pack/0011-neodesk_rules.xml /var/ossec/etc/rules/
sudo install -m 0660 -o wazuh -g wazuh pack/0011-neodesk_decoders.xml /var/ossec/etc/decoders/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

## Dashboards

Open these dashboards under **Dashboard Management → Dashboards** after
installing the rules and sending NeoDesk events.

| Dashboard | What it shows |
|---|---|
| NeoDesk overview | Events by category and alert level, top rules, devices and actors, and the latest events with links to NeoDesk |
| NeoDesk remote sessions | Starts by time, kind, transport and attendance, top operators and devices, starts by UTC hour, refusals by time and reason, file transfers by time and direction, alarms by kind, and recent session activity |
| NeoDesk sign-ins and accounts | Successes and failures, failures by address and by account when recorded, lockouts, second-factor events and account or role changes |
| NeoDesk administration and fleet | Audit entries by category, audit entries at level 7 or higher, access changes, backup and recording activity, task starts by type and account, and fleet run status and failures |
| NeoDesk security events | Security reports over time by type, by reason and by address, relay node reports, device token refusals, waiting join requests, and suppression summaries |

The time picker uses the alert timestamp, when Wazuh handled the event.
Panels for specific event types fill in as those events reach the alerts index.
The dashboard file references your tenant's existing `wazuh-alerts-*`
index pattern.

File transfer charts count reports from devices. The latest transfers show
direction, file count and size when recorded. File names and paths are
available in the underlying event only when the forwarding target enables them.

The security charts count alert records. Relay nodes and device token checks
can report several occurrences in one alert. The **Security event suppression
summaries** table shows separately how many reports a cap omitted.

### Prepare the alert fields

Session duration is shown only in the latest sessions table, in seconds, since
Wazuh 4.x indexes decoded numbers as keywords.

Open the Wazuh home page once in the tenant that will hold the dashboards.
Its health check creates the default index pattern with the ID
`wazuh-alerts-*`, which these saved objects reference. A pattern created
by hand can have the same title with a different ID. If that prevents the
health check from creating the default, a dashboard administrator can
create the default in that tenant through the Saved Objects API. Send
`POST /api/saved_objects/index-pattern/wazuh-alerts-%2A` with
`{"attributes":{"title":"wazuh-alerts-*","timeFieldName":"timestamp"}}`.

After alerts arrive, open **Dashboard Management → Index patterns** and
select `wazuh-alerts-*` in the tenant that will hold the dashboards. Select
**Refresh field list** and confirm. This makes the indexed
`data.neodesk.*` fields available to panels. Refresh again if fields are
added later. The same step is needed on OpenSearch Dashboards 2.19.6
(Wazuh 4.10.5) and 2.19.7 (Wazuh 4.14.11).

### Import or update

In the dashboard UI, open **Dashboard Management →
Saved objects → Import** and select
[`neodesk-dashboards.ndjson`](dashboards/neodesk-dashboards.ndjson). Enable
overwrite for updates. The five dashboards appear under **Dashboards**.

To import with the script, run this from `contrib/wazuh/` with the dashboard
URL and a login that can write saved objects in your tenant.

```sh
bash dashboards/import.sh --url https://dashboard.example.com --user analyst \
  --password-file /path/to/password
```

If multitenancy is enabled, select the target tenant in the UI or pass
`--tenant TENANT` to the script. Leave out `--password-file` to read one
password line from stdin. Use `--cacert` if the dashboard uses a private
CA. The script requires HTTPS unless you pass `--allow-http`.

To make the NeoDesk links clickable, edit `data.neodesk.link` on
`wazuh-alerts-*`. Set the format to **Url** and type to **Link**, use
`{{rawValue}}` as the URL template and **Open in NeoDesk** as the label,
then save. The optional `--link-format` import flag applies those settings
to that field in the selected tenant and preserves the other field
formats.

### Remove

Run the same import command with `--remove` to delete these dashboards
and their panels by saved object ID. In the UI, you can delete the five
dashboards and their NeoDesk searches and visualizations under **Saved
objects**. The alerts index pattern and its field formats stay in place.

## Rule ids

The pack uses the 1000 rule ids from 117000 to 117999:

| Ids | Rules |
|---|---|
| 117000 | The root rule: every NeoDesk event (level 0, no alert) |
| 117001 to 117049 | A rule per kind of event: sessions, sign-ins, administration, fleet, devices, security, responses, alerts, support, the integration itself (level 0) |
| 117050 to 117199 | A rule per event type, such as `session.started` |
| 117200 to 117899 | A rule per audit log action, such as `role_changed` |
| 117900 to 117999 | Kept for rules that look at several events together |

An id always means the same event in every release, so rules of your own
can rely on it. When ids of this range are taken on your manager, export
the pack with another base. Every id moves by the same amount, and the
1000 ids must stay inside Wazuh's range for custom rules, 100000 to 120000:

```sh
neodesk-server wazuh pack export --base 101000 --out neodesk-wazuh-pack
sudo bash install.sh --pack neodesk-wazuh-pack
```

## Levels and groups

| Level | What it means | Examples |
|---|---|---|
| 3 | Routine work | A session started, a ticket changed |
| 4 | Routine work that failed or touches monitoring and recordings | An alert rule paused |
| 5 to 6 | Access starts, ends or widens | A sign-in failed, a device password shown, an access policy changed |
| 7 to 8 | Strong changes to access | A role or API token created, two-factor sign-in reset by an admin, a backup restored |
| 10 | Something that looks like an attack | Locked out after failed sign-ins, a banned device signing in |

Wazuh stores alerts from level 3 by default, so every event with a rule of its own
shows up. MITRE ATT&CK techniques are only on rules of level 8 and up.

Every rule is in the group `neodesk` and in one group of its kind:
`neodesk_session`, `neodesk_signin`, `neodesk_admin`, `neodesk_fleet`,
`neodesk_device`, `neodesk_security`, `neodesk_response`, `neodesk_alert`,
`neodesk_support` or `neodesk_integration`. Sign-ins are also in Wazuh's
`authentication_success` or `authentication_failed`. Compliance tags
(PCI DSS, GDPR, HIPAA, NIST 800-53, TSC) are on the rules where the event
is what the control asks to log, and show in alerts as `rule.pci_dss`,
`rule.gdpr` and so on.

An audit log action or a sign-in that the pack has no rule for, for
example from a newer NeoDesk server, still raises the rule of its event
type: 117069 for audit log entries, 117070 to 117075 for sign-ins.

## Check that it works

Paste an event into `wazuh-logtest` on the manager:

```sh
echo '{"integration":"neodesk","neodesk":{"schema":1,"event":{"type":"session.started","category":"session","action":"session_started"}}}' |
    sudo /var/ossec/bin/wazuh-logtest
```

The end of the output names the rule:

```
**Phase 3: Completed filtering (rules).
	id: '117063'
	level: '3'
	description: 'NeoDesk: Remote session started'
	groups: '['neodesk', 'neodesk_session']'
```

To check every rule at once, run the test events through logtest, as the
install does:

```sh
sudo /var/ossec/framework/python/bin/python3 neodesk_pack.py logtest --vectors pack/neodesk_vectors.jsonl
```

## Rules of your own

Hang them on the pack's ids with `if_sid`, in a file of your own (not in
`0011-neodesk_rules.xml`, which an update replaces; `local_rules.xml` works,
since it loads after the pack). For example, a louder alert
when a role changes outside office hours:

```xml
<group name="local,">
  <rule id="100100" level="12">
    <if_sid>117575</if_sid>
    <time>6 pm - 8 am</time>
    <description>NeoDesk role changed outside office hours</description>
  </rule>
</group>
```

## Update

Get the files of the new NeoDesk release (this folder, or
`neodesk-server wazuh pack export` from the new server) and run
`install.sh` again. It replaces the two files and keeps the previous ones
when the new pack doesn't pass. `pack/manifest.json` has the pack's
version; the header of each XML file names it too.

## Remove

```sh
sudo bash install.sh --uninstall
```

It removes the two files, checks the configuration and reloads or
restarts the manager like the install. When rules of your own still hang
on the pack's ids, Wazuh would drop them without an error, so the script
names them, keeps the pack and stops; remove or change those rules first.

## Sending events to Wazuh

Open the event settings of a connection with `neodesk wazuh events-show <id>`.
The target starts switched off. To enable it in the default file mode, run
`neodesk wazuh events-update <id> -F enabled=true`. An empty event list
subscribes to every eligible type. An organization connection receives
only its organization's events and excludes audit entries and sign-ins.
File paths and file names are off by default. Enable them explicitly
with `--include-file-names=true`. Custom device fields are off by default. When enabled, restricted fields
and fields from other organizations are excluded.

Pending deliveries keep their order and use the current settings when
sent. Switching off pauses the backlog. A known unsupported Wazuh version
pauses API delivery. Pending deliveries survive a NeoDesk restart or an
extended receiver outage. Use `neodesk wazuh events-deliveries <id>` to
see the queue. A delivery is at least once up to the acknowledgment each
transport offers below. Use `neodesk.event.id` to identify duplicates.

### File

A delivery is acknowledged when NeoDesk has written and synced its line
to `<data dir>/wazuh/neodesk.json`. The target's GET response reports
the absolute path as `file_path`. Wazuh attributes the events to the
agent that reads the file.

On a native installation, use `file_path` as the `location` in the
[localfile.xml](localfile.xml) example. The path is `wazuh/neodesk.json`
under the console's `DATA_DIR`, which defaults to `data` under
`CONSOLE_DIR`. With the Compose example, NeoDesk writes
`/app/data/wazuh/neodesk.json` in the container. The host agent uses
`/var/lib/neodesk/wazuh/neodesk.json` as shown in the example.

Keep `only-future-events` set to `no`. Configure the agent on every
host in a NeoDesk cluster with the path it can read. One NeoDesk
instance holds the `wazuh-file` lease and appends lines.

Set `WAZUH_FILE_GID` on the NeoDesk server to the numeric group of the
agent. The NeoDesk process must be allowed to assign that group, and the
agent must be able to traverse the host data directory. For Docker,
[compose.file.yml](compose.file.yml) bind mounts just the event directory.
Create `/var/lib/neodesk/wazuh` on the host with the NeoDesk process's UID
and group, and give the Wazuh agent access to that group. On an existing
installation, use NeoDesk's current `PGID` as `WAZUH_FILE_GID`. Point the
agent at the host path and restart it after changing its configuration.

Only one connection can enable file mode. The agent reading this path
has a single destination. Even for a connection scoped to an organization,
the file goes to the manager the host agent is enrolled with. Before moving the file to a different Wazuh
server, account for the events already in the current and rotated files.

The writer rotates by rename at 50 MB and keeps five rotated files.
It waits five minutes between rotations and pauses delivery if the
current file reaches 200 MB during that wait. An agent that is down
across a rotation never reads the lines in the file it missed. A write
acknowledgment confirms the sync to disk. The agent's uptake is checked
separately.

### API and syslog

Use API mode with Wazuh 4.8 or later in the 4.x series and a Wazuh API
user with `event:ingest`. NeoDesk sends at most 100 lines per request,
defaulting to 20 requests per minute and allowing up to 30. The
connection's own request budget also applies and reserves five requests
per minute for other operations. Wazuh's answer confirms
which lines it passed to analysisd. NeoDesk retries transient refusals
and keeps confirmed lines out of subsequent attempts. This mode attributes
events to the manager.

For syslog, configure the manager's input to accept the NeoDesk server
addresses. Set `mode=syslog` and `syslog_address=tcp://manager:514` or
`udp://manager:514`. The input accepts no TLS. NeoDesk sends the JSON line
with the RFC 3164 header, a UTC timestamp and the tag `neodesk`. A
successful write confirms that the local socket accepted the frame.
TCP sends a newline after each frame and UDP sends one frame per datagram.

### Checking the delivery path

Run `neodesk wazuh events-test <id>` to send a heartbeat through the
ordered queue and look for it in the indexer. The command returns a
pending check. Read the result with `neodesk wazuh events-show <id>`.
A cluster checks enabled targets hourly, up to four at a time. The
result appears on the event target and in Prometheus metrics.

A connection with no indexer reader is reported as `not_checked`.
The check distinguishes a heartbeat that was never sent, a failed or
incomplete indexer search, a heartbeat missing after the wait, and an
alert found with its elapsed time. When the search works but the
heartbeat is missing, the check also looks for any recent NeoDesk alert.
If other events are arriving, verify the heartbeat rule from the
current content pack.
