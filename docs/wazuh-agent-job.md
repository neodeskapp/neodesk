# The `wazuh_agent` job

How the NeoDesk server has the NeoDesk client install, enrol and report a
Wazuh 4.x agent (plan parts C1 and C3). The same text is in the client
repository at `docs/wazuh-agent-job.md`; a change to one is a change to
both.

## Capability

A client that knows this job lists `wazuh_agent_v1` in the `capabilities`
of its device identity (register, sysinfo and the verified heartbeat). In
this version only a client on Linux that runs as root (NeoDesk Headless,
or the root service) lists it; Windows and macOS list nothing and answer
the job with `unsupported_os` (W70). The server sends the job only to a
device whose last verified identity lists it and whose system is Linux; to
any other device it refuses before anything is registered in Wazuh, with
the code `wazuh_agent_unsupported` or `os_unsupported`. A client that gets
the job without knowing it answers `unsupported_type`, as for any unknown
fleet task type. A client keeps working with a server that never sends it:
the report in the snapshot is then stored like any other snapshot kind and
read by nobody.

## The job

A fleet task of type `wazuh_agent`, delivered as a `fleet.run` command in
the sealed answer to a verified heartbeat, like every fleet task. The
server puts commands only into an answer it seals to a response key the
device signed; a heartbeat without one gets no commands. Instead of
`script` the command carries the object `wazuh_agent`:

```json
{
  "run_id": 12, "task_id": 3, "type": "wazuh_agent", "timeout_seconds": 900,
  "wazuh_agent": {
    "v": 1,
    "action": "ensure",
    "connection": "8c0f3a51e2d94b7c",
    "ref": "3f9c0d7e21b84a6f9e0c5d2b7a1e4f60",
    "manager": {"address": "wazuh.example.com", "port": 1514, "protocol": "tcp", "version": "4.14.11"},
    "packages": [
      {"os": "linux", "arch": "x86_64", "format": "deb", "version": "4.14.11",
       "url": "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb",
       "sha512": "be316bf7…", "size": 13673850}
    ],
    "labels": {"neodesk.device_id": "123456789", "neodesk.url": "https://desk.example.com/devices?open=123456789", "neodesk.org": "Example Ltd"},
    "audit_file": true,
    "enrolment": {"agent_id": "017", "agent_name": "pc-01-123456789", "key": "<64 hex digits>"}
  }
}
```

| Field | Type and limits |
|---|---|
| `v` | 1. Another number is refused (`invalid_job`). |
| `action` | `ensure` or `report`. `upgrade` and `remove` are reserved (below); this version answers them `unsupported_action`. |
| `connection` | The connection's id, `[A-Za-z0-9_-]{1,64}`. The client keeps it in its own state (below) and echoes it. |
| `ref` | The install this job belongs to, `[A-Za-z0-9_-]{1,64}`. The server finds its enrolment by it; the client only echoes it. |
| `manager.address` | A DNS name (`[A-Za-z0-9.-]`, labels of 1 to 63, at most 253) or an IPv4 or IPv6 address, without brackets. |
| `manager.port` | 1 to 65535, 1514 when missing. |
| `manager.protocol` | `tcp` (default) or `udp`. |
| `manager.version` | The manager's version, `X.Y.Z`. The client installs no package above it. |
| `packages` | 1 to 8 entries; the client takes the first whose `os`, `arch` and `format` fit this device. |
| `packages[].os` | `linux`; `windows` is accepted in the job and kept for the Windows part, which this version doesn't run. |
| `packages[].arch` | `x86_64`, `aarch64` or `any`. |
| `packages[].format` | `deb` or `rpm` (`msi` for the Windows part). Linux takes `deb` where dpkg is the package manager, else `rpm`. |
| `packages[].version` | `X.Y.Z`, never above `manager.version`. |
| `packages[].url` | `https://`, at most 2048 characters, no user part. Wazuh's own address, or the https address of a mirror the server's administrator named. |
| `packages[].sha512` | 128 hex digits. The download is hashed while it is written and nothing runs unless the hash is this one. |
| `packages[].size` | Optional, bytes. The download stops above it, and above 200 MiB in any case. |
| `labels` | Exactly the three keys shown. Values up to 256 characters, no control characters and none of `<>&"'`; `neodesk.url` is empty or `https://`. |
| `audit_file` | Whether the block reads the device audit file (part E). |
| `take_over` | Optional, `false` when missing. Whether `ensure` may take over an agent NeoDesk doesn't manage (part C4). This version's server never sends it. |
| `enrolment` | Only in `ensure`, only in the sealed answer. `agent_id` is `[0-9]{3,9}`, `agent_name` `[A-Za-z0-9_.-]{1,128}`, `key` 64 hex digits. An `ensure` without it is refused (`enrolment_missing`). |

`timeout_seconds` bounds the whole job (10 to 3600; the server sends 900).
Every step runs inside it: the download, the package manager, the service
commands, the reads of the agent's files and the wait for the connection.

### Reserved actions

They will use the same object; this version refuses them.

- `upgrade`: `manager` and `packages` as for `ensure`; installs the package
  over the agent NeoDesk manages when it is older, keeps the block and the
  keys.
- `remove`: `{"v": 1, "action": "remove", "connection": "…", "only_managed": true}`;
  stops and uninstalls the agent (with `only_managed` only one NeoDesk
  manages) and reports `installed: false`. The server deletes the agent in
  Wazuh afterwards.

## NeoDesk's own state

Whether NeoDesk manages the agent is NeoDesk's record, not something read
from the agent's files. The client keeps it in the file `managed.json` of
its own folder `/var/lib/neodesk-wazuh`, which it opens as it opens the
device audit folder (parent chain checked, made with its final rights,
root only), as a state file of that folder (a regular file of root with
one link, at most a few KiB, replaced by an exclusive new file and a
rename):

```json
{"v": 1, "connection": "8c0f3a51e2d94b7c", "agent_id": "017", "key_fp": "<64 hex digits>"}
```

The client writes it right after it installed the agent where there was
none (with an empty `agent_id` and `key_fp`: NeoDesk installed it and
hasn't enrolled it yet), and after it wrote `client.keys` for a job. The
agent counts as NeoDesk's when the file exists and the agent's
`client.keys` holds the agent id and a key with the fingerprint it names
(an empty or missing `client.keys` for the empty values).

## The key's fingerprint

`key_fp` is the SHA-256, in lower-case hex, of the ASCII text
`neodesk-wazuh-agent-key-v1:` followed by the key (the 64 hex digits of
the fourth field of `client.keys`, as Wazuh wrote them). Server and client
compute it the same way. It names a key without revealing it: the server
keeps it with each registration it made, the client reports it, and the
key itself never leaves the function that read it (the client wipes its
copy after hashing).

## What `ensure` does

1. Refuses unless the client runs as root on Linux. Answer: status
   `permission_denied`, code `not_elevated`; on Windows and macOS status
   `unsupported`, code `unsupported_os`.
2. Reads the agent as `report` does, and NeoDesk's state. When an agent is
   there (its folder or its package) and NeoDesk's state is missing:
   status `error`, code `agent_not_managed`, nothing changed. When the
   state names another connection, or the agent's `client.keys` holds
   another agent id or a key with another fingerprint than the state names:
   code `agent_managed_elsewhere`, nothing changed. With `take_over: true`
   neither refuses. An installed agent whose version can't be read is
   refused with `version_unreadable` before anything is installed, so no
   install can downgrade it.
3. Picks the package. Refuses one above `manager.version`
   (`package_newer_than_manager`) and an installed agent above it
   (`agent_newer_than_manager`). Installs when the agent is missing or older
   than the package; never downgrades.
4. Downloads into `/var/lib/neodesk-wazuh`, at most 200 MiB and within the
   job's time, hashing as it writes. Every hop is https to the host of the
   package's `url`: a redirect elsewhere or to plain http ends the job with
   `download_failed` before anything of the answer is read, and the client
   sends no request before the download that could go out over http. A
   wrong hash removes the file and ends the job with `hash_mismatch`; the
   file is removed in every other case too.
5. Installs without questions: `apt-get install ./…deb` (or `dpkg -i`) or
   `dnf`/`yum`/`rpm` with `WAZUH_MANAGER` and `WAZUH_MANAGER_PORT` in the
   environment. Wazuh's installer writes the manager into its own stock
   block; without it the agent tries the placeholder `MANAGER_IP` first and
   connects a minute late on every reconnect (measured on 4.14.11).
6. Writes the NeoDesk block into the agent's `ossec.conf` (below).
7. Writes `client.keys` as the single line
   `<agent_id> <agent_name> any <key>`. When the file holds that line
   already, with its fixed owner and mode, nothing is written.
8. Writes NeoDesk's state with the connection, the agent id and the key's
   fingerprint.
9. Starts the service (`wazuh-agent` through systemd, else
   `wazuh-control`), restarting it when the block or the keys changed.
10. Waits up to 90 seconds (within the job's time) for `status='connected'`
    in the agent's state file `wazuh-agentd.state`, counted only from a
    state file written after this run started or restarted the service
    (after the job started when it didn't touch the service). Not
    connected by then: status `error`, code `not_connected`, with the
    report.

A second `ensure` with the same job changes nothing: the result has an
empty `changes` list. A refusal changes nothing. A failure after the
first write (a write, the service, `not_connected`) puts the earlier
`ossec.conf`, `client.keys` and NeoDesk's state back and restarts the
service when this run had restarted it; a package this run installed
stays, with NeoDesk's state naming it as NeoDesk's.

### Files in the agent's folder

The client trusts nothing it finds in `/var/ossec/etc`, which belongs to
Wazuh's own account (`wazuh:wazuh` 0770):

- It walks to the folder through folder handles without following links,
  each folder from `/` to `/var/ossec` owned by root and writable by no
  one else, then takes the handle of `etc`.
- Every open is relative to that handle, with `O_NOFOLLOW` and
  `O_NONBLOCK`, takes only a regular file with one link, and reads a
  bounded amount: at most 1 MiB of `ossec.conf`, the first line of
  `client.keys` (at most 4 KiB).
- Every write creates a new file under a random name exclusively through
  the handle, sets owner and mode on that new file to fixed values, never
  copied from the file it replaces, and renames it through the handle:
  `ossec.conf` `root:wazuh` 0660, `client.keys` `root:wazuh` 0640, what
  Wazuh's own packages set. No path-based
  `chmod` or `chown`.
- Anything else at those names (a link, a FIFO, a file too large, a file
  with two links) ends the job with `agent_folder_unsafe`, nothing
  changed.

### NeoDesk's block

NeoDesk's part of `ossec.conf` is a second `<ossec_config>` root at the end
of the file between two exact lines:

```xml
<!-- NeoDesk begin: managed by NeoDesk, changes here are replaced -->
<ossec_config>
  <client><server><address>wazuh.example.com</address><port>1514</port><protocol>tcp</protocol></server></client>
  <enrollment><enabled>no</enabled></enrollment>
  <labels>
    <label key="neodesk.device_id">123456789</label>
    …
  </labels>
  <localfile>…the device audit file, with audit_file…</localfile>
</ossec_config>
<!-- NeoDesk end -->
```

It holds the manager (`<client><server>`), `<enrollment><enabled>no`
(no enrolment through port 1515), the three labels and, with `audit_file`,
a `<localfile>` for the device audit file with `log_format` json and
`only-future-events` no. Values are checked as above and XML-escaped.

The client finds the two lines with a scanner that knows XML comments and
CDATA: a marker inside another comment or inside CDATA is text, not a
marker. Only a begin line followed by an end line, both outside any other
comment or CDATA, is the block. It replaces exactly those lines and what
is between them; nothing after the end marker's line is consumed. Without
a block it appends one at the end. A begin without an end, a second
begin, or an end before a begin ends the job with `config_failed`,
nothing changed. Unchanged text with the fixed owner and mode is not
written.

## The answer

Every final answer of a `wazuh_agent` run is a `fleet.run` result with these
members besides `run_id`, `started_at`, `finished_at`:

```json
{
  "exit_code": null,
  "code": "",
  "output": "The Wazuh agent 4.14.11 is installed and connected (agent 017).",
  "changes": ["installed", "config", "keys", "service"],
  "wazuh_agent": { "…": "the report, below" },
  "snapshot": {"kind": "wazuh_agent", "status": "ok", "collected_at": "…", "data": { "…": "the report" }}
}
```

| Status | When |
|---|---|
| `ok` | Done; for `ensure` the agent is connected. |
| `error` | `code` says why: `invalid_job`, `unsupported_action`, `no_package`, `package_newer_than_manager`, `agent_newer_than_manager`, `agent_not_managed`, `agent_managed_elsewhere`, `version_unreadable`, `agent_folder_unsafe`, `enrolment_missing`, `download_failed`, `download_too_large`, `hash_mismatch`, `install_failed`, `config_failed`, `keys_failed`, `service_failed`, `not_connected`. |
| `permission_denied` | `not_elevated`. |
| `unsupported` | `unsupported_os` (Windows and macOS in this version). |

`changes` names what this run changed: `installed`, `upgraded`, `config`,
`keys`, `service`. `output` is a sentence for the console and never holds a
key, a path of `client.keys`' contents or anything the package manager
printed about the key.

The server takes a successful `ensure` only when its report names the
agent id and the `key_fp` of the registration it made for that run;
anything else ends the install (`not_confirmed`).

## The report (`wazuh_agent` snapshot)

The client sends it in the hourly snapshots (with the hardware inventory),
in each `wazuh_agent` answer, and for `action: report`:

```json
{
  "v": 1,
  "supported": true,
  "readable": true,
  "installed": true,
  "managed": true,
  "version": "4.14.11",
  "agent_id": "017",
  "key_fp": "<64 hex digits>",
  "manager": "wazuh.example.com:1514",
  "service": "running",
  "state": "connected",
  "last_keepalive": "2026-12-06T20:31:28Z",
  "last_ack": "2026-12-06T20:31:30Z",
  "error": ""
}
```

| Member | Source |
|---|---|
| `supported` | `false` on Windows and macOS in this version; the rest is then empty. |
| `readable` | Whether the client could read the agent's files. A client without full rights on Linux can't (`/var/ossec` is `root:wazuh` 0750). |
| `installed` | The service (`wazuh-agent.service`) or the agent's folder exists. |
| `managed` | NeoDesk's state names this agent: the same agent id and key fingerprint as `client.keys`. |
| `version` | `VERSION.json` (4.12 and later), else `VERSION="v…"` in `bin/wazuh-control`. |
| `agent_id` | The first field of the first line of `client.keys`, only when it is 3 to 9 digits. |
| `key_fp` | The fingerprint of the fourth field of that line (above), only when it is 64 hex digits; empty otherwise. |
| `manager` | The first `<server>` of NeoDesk's block, else of the file: `address:port`. |
| `service` | `running`, `stopped`, `missing`, `unknown`. |
| `state` | `status` of the agent's state file `wazuh-agentd.state`: `connected`, `pending`, `disconnected`; `stopped` when the service doesn't run, `not_installed`, `unknown`. |
| `last_keepalive`, `last_ack` | From the state file, as RFC 3339 UTC, empty when the file has none (4.14.11 leaves `last_keepalive` empty while connected; `last_ack` is set). |
| `error` | A short code when something could not be read: `not_readable`, `keys_unreadable`, `state_unreadable`, `folder_unsafe`. |

Never in the report, a result, a log line or an error text: the key, any
field of `client.keys` but the first, `authd.pass`.

### What authenticates the report, and what it can't prove

The report travels in the telemetry of a verified heartbeat: sealed to the
server's key and signed with the device's own key, which the server pinned
when the device enrolled with NeoDesk. So it proves that the NeoDesk client
holding device D's key sent it. It does not prove that it is true: an
administrator of D controls the files the client reads (and the client
itself), so D's report can name any agent id, version and state.

What it can't fake is a key it never had. The server takes a report as
proof of a link (W60, W70, "reported") only when it names an agent NeoDesk
registered for D's device row, Wazuh still lists that agent with the
registration time NeoDesk recorded, and the report's `key_fp` is the
fingerprint NeoDesk recorded for that registration. A report that is
missing or older than 26 hours ends the proof. A report that names an
agent without that (one NeoDesk didn't register for D, or with another
fingerprint) proves nothing; it becomes the strongest suggestion
(`device_report`), which a person confirms. Version and state from a
report are shown as what the device says; whether the agent is connected
comes from Wazuh.

## The enrolment key

The server reserves the install first (one per device and connection),
then registers the agent with `POST /agents` under the name
`<host name>-<device id>` (the host name reduced to `[A-Za-z0-9_.-]`),
reads back its registration time, puts it into the connection's agent
group when the connection names one, and keeps the registration with the
key's fingerprint. It reuses an agent it registered before only when
Wazuh's id and registration time are still the recorded ones; when they
can't be read it refuses.

The key is sealed with the integrations' Box into the table
`wazuh_enrolments`, bound to the install's `ref`, the fleet run, the
device row with its signing key, its organization and the connection's
generation, with an expiry of 24 hours, the time the command waits for its
device. The fleet command in the database holds no key: the server adds
`enrolment` while it builds the sealed answer for the device, and only
when the answer is sealed and everything it is bound to still holds.
When any of them changed (the connection switched off, deleted or
re-pointed; the device deleted, re-keyed or moved; the run cancelled or
timed out), the install ends: the key row is deleted, the waiting command
is withdrawn before it goes out, and the registration is removed from
Wazuh, or noted for removal by the job when Wazuh can't be reached. The
key row is deleted too when the device's answer confirms the agent and the
key's fingerprint. Deleting the row never needs the key.

After a successful answer the device's state is `installed` until a sync
of Wazuh has seen that agent connected after the install; `connected`
always comes from Wazuh.
