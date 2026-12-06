# Rules and a decoder for Wazuh 4.x

This folder has rules and a decoder for the events NeoDesk sends to Wazuh,
and a script that installs them on a Wazuh manager. With them, every
NeoDesk event (a remote session, a sign-in, a changed role, an audit log
entry) becomes a Wazuh alert with its own rule id, a level, groups,
compliance tags and, for what looks like an attack, a MITRE ATT&CK
technique.

The pack is for Wazuh 4.x. CI checks every rule on Wazuh 4.10 and 4.14;
older versions are not supported. Wazuh 5.0 has no XML rules and needs a
pack of its own.

## Files

| File | What it is | Where it goes |
|---|---|---|
| `pack/neodesk_rules.xml` | The rules | `/var/ossec/etc/rules/` |
| `pack/neodesk_decoders.xml` | A decoder for events that arrive over syslog | `/var/ossec/etc/decoders/` |
| `pack/neodesk_vectors.jsonl` | Test events, one per line, with the rule each must raise | stays here |
| `pack/manifest.json` | Pack version, rule ids, minimum Wazuh version, the files' hashes | stays here |
| `install.sh` | Installs, updates and removes the pack | run on the manager |
| `analysisd.py` | Sends the test events through Wazuh's logtest and reloads the rules; `install.sh` uses it | stays here |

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
  it.

## Install

On the Wazuh manager (on a cluster: the master, which copies the files to
the workers), as root:

```sh
sudo ./install.sh
```

The script:

1. Checks the pack against its manifest and the Wazuh version.
2. Copies `neodesk_rules.xml` and `neodesk_decoders.xml` into
   `/var/ossec/etc/rules` and `/var/ossec/etc/decoders`.
3. Checks the configuration with `wazuh-analysisd -t`.
4. Sends every test event through Wazuh's logtest, once as a JSON line and
   once as a syslog line, and checks the rule id, level, groups and
   decoder of each.
5. Has the manager load the new rules: Wazuh 4.13 and later reload them
   without a restart; older versions need a restart of the manager, which
   the script asks for first (`--yes` skips the question, `--no-reload`
   leaves it to you).

When a step fails, the script puts the previous files back. It only ever
writes or removes files whose names start with `neodesk`.

To install a pack the server exported, name its folder:
`sudo ./install.sh --pack /path/to/neodesk-wazuh-pack`.

By hand, without the script:

```sh
sudo install -m 0660 -o wazuh -g wazuh pack/neodesk_rules.xml /var/ossec/etc/rules/
sudo install -m 0660 -o wazuh -g wazuh pack/neodesk_decoders.xml /var/ossec/etc/decoders/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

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
sudo ./install.sh --pack neodesk-wazuh-pack
```

## Levels and groups

| Level | What it means | Examples |
|---|---|---|
| 3 | Routine work | A session started, a ticket changed |
| 4 | Routine work that failed or touches monitoring and recordings | An alert rule paused |
| 5 to 6 | Access starts, ends or widens | A sign-in failed, a device password shown, an access policy changed |
| 7 to 8 | Strong changes to access | A role or API token created, two-factor sign-in reset by an admin, a backup restored |
| 10 | Something that looks like an attack | Locked out after failed sign-ins, a banned device signing in |

Wazuh stores alerts from level 3, so every event with a rule of its own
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
sudo /var/ossec/framework/python/bin/python3 analysisd.py logtest --vectors pack/neodesk_vectors.jsonl
```

## Rules of your own

Hang them on the pack's ids with `if_sid`, in a file of your own (not in
`neodesk_rules.xml`, which an update replaces). For example, a louder alert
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
sudo ./install.sh --uninstall
```

It removes the two files, checks the configuration and reloads or
restarts the manager like the install. When rules of your own still hang
on the pack's ids, Wazuh would drop them without an error, so the script
names them, keeps the pack and stops; remove or change those rules first.
