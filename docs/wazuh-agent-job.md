# The `wazuh_agent` job

How the NeoDesk server has the NeoDesk client install, enrol and report a
Wazuh 4.x agent (plan parts C1 and C3). The same text is in the client
repository at `docs/wazuh-agent-job.md`; a change to one is a change to
both.

## Capability

A client that knows this job lists `wazuh_agent_v1` in the `capabilities`
of its device identity (register, sysinfo and the verified heartbeat). The
server sends the job only to a device whose last verified identity lists
it; to any other device it refuses before anything is registered in
Wazuh, with the code `wazuh_agent_unsupported`. A client that gets the job
without knowing it answers `unsupported_type`, as for any unknown fleet
task type. A client keeps working with a server that never sends it: the
report in the snapshot is then stored like any other snapshot kind and
read by nobody.

## The job

A fleet task of type `wazuh_agent`, delivered as a `fleet.run` command in
the sealed answer to a verified heartbeat, like every fleet task. Instead
of `script` it carries the object `wazuh_agent`:

```json
{
  "run_id": 12, "task_id": 3, "type": "wazuh_agent", "timeout_seconds": 900,
  "wazuh_agent": {
    "v": 1,
    "action": "ensure",
    "connection": "8c0f3a51e2d94b7c",
    "manager": {"address": "wazuh.example.com", "port": 1514, "protocol": "tcp", "version": "4.14.11"},
    "packages": [
      {"os": "linux", "arch": "x86_64", "format": "deb", "version": "4.14.11",
       "url": "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb",
       "sha512": "be316bf7…", "size": 13673850}
    ],
    "labels": {"neodesk.device_id": "123456789", "neodesk.url": "https://desk.example.com/devices?open=123456789", "neodesk.org": "Example Ltd"},
    "audit_file": true,
    "manage_existing": false,
    "enrolment": {"agent_id": "017", "agent_name": "pc-01-123456789", "key": "<64 hex digits>"}
  }
}
```

| Field | Type and limits |
|---|---|
| `v` | 1. Another number is refused (`invalid_job`). |
| `action` | `ensure` or `report`. `upgrade` and `remove` are reserved (below); this version answers them `unsupported_action`. |
| `connection` | The connection's id, `[A-Za-z0-9_-]{1,64}`. The client only echoes it. |
| `manager.address` | A DNS name (`[A-Za-z0-9.-]`, labels of 1 to 63, at most 253) or an IPv4 or IPv6 address, without brackets. |
| `manager.port` | 1 to 65535, 1514 when missing. |
| `manager.protocol` | `tcp` (default) or `udp`. |
| `manager.version` | The manager's version, `X.Y.Z`. The client installs no package above it. |
| `packages` | 1 to 8 entries; the client takes the first whose `os`, `arch` and `format` fit this device. |
| `packages[].os` | `windows` or `linux` (`macos` comes with the Mac part). |
| `packages[].arch` | `x86_64`, `aarch64` or `any` (the Windows MSI installs on both). |
| `packages[].format` | `msi`, `deb` or `rpm`. Linux takes `deb` where dpkg is the package manager, else `rpm`. |
| `packages[].version` | `X.Y.Z`, never above `manager.version`. |
| `packages[].url` | `https://`, at most 2048 characters. Wazuh's own address, or any https address the server names (a mirror on the NeoDesk server later). Redirects must stay on https. |
| `packages[].sha512` | 128 hex digits. The download is hashed while it is written and nothing runs unless the hash is this one. |
| `packages[].size` | Optional, bytes. The download stops above it, and above 200 MiB in any case. |
| `labels` | Exactly the three keys shown. Values up to 256 characters, no control characters and none of `<>&"'`; `neodesk.url` is empty or `https://`. |
| `audit_file` | Whether the block reads the device audit file (part E). |
| `manage_existing` | Whether an agent that is already there without NeoDesk's block gets it. `false` leaves such an agent alone (`agent_not_managed`). |
| `enrolment` | Only in `ensure`, only in the sealed answer. `agent_id` is `[0-9]{3,9}`, `agent_name` `[A-Za-z0-9_.-]{1,128}`, `key` 64 hex digits. Missing when the device is enrolled already. |

`timeout_seconds` bounds the whole job (10 to 3600; the server sends 900).

### Reserved actions

They will use the same object; this version refuses them.

- `upgrade`: `manager` and `packages` as for `ensure`; installs the package
  over the agent NeoDesk manages when it is older, keeps the block and the
  keys.
- `remove`: `{"v": 1, "action": "remove", "connection": "…", "only_managed": true}`;
  stops and uninstalls the agent (with `only_managed` only one with
  NeoDesk's block) and reports `installed: false`. The server deletes the
  agent in Wazuh afterwards.

## What `ensure` does

1. Refuses unless the client runs with full rights: SYSTEM on Windows, root
   on Linux (Headless, or the root service). Answer: status
   `permission_denied`, code `not_elevated`.
2. Reads the agent as `report` does. An agent without NeoDesk's block and
   `manage_existing: false`: status `error`, code `agent_not_managed`,
   nothing changed.
3. Picks the package. Refuses one above `manager.version`
   (`package_newer_than_manager`) and an installed agent above it
   (`agent_newer_than_manager`). Installs when the agent is missing or older
   than the package; never downgrades.
4. Downloads into a folder only administrators can write (Windows
   `%ProgramFiles%\NeoDesk Wazuh`, Linux `/var/lib/neodesk-wazuh`, made with
   its final rights after the parent chain was checked, as the device audit
   folder is), at most 200 MiB and within the job's time, hashing as it
   writes. A wrong hash removes the file and ends the job with
   `hash_mismatch`; the file is removed in every other case too.
5. Installs without questions: `msiexec /i … /qn WAZUH_MANAGER=…
   WAZUH_MANAGER_PORT=…`; on Linux `apt-get install ./…deb` (or `dpkg -i`)
   or `dnf`/`yum`/`rpm` with `WAZUH_MANAGER` and `WAZUH_MANAGER_PORT` in the
   environment. Wazuh's installer writes the manager into its own stock
   block; without it the agent tries the placeholder `MANAGER_IP` first and
   connects a minute late on every reconnect (measured on 4.14.11).
6. Writes the NeoDesk block into the agent's `ossec.conf`: everything from
   the line `<!-- NeoDesk begin … -->` to `<!-- NeoDesk end -->` is replaced
   as a whole, or appended at the end when there is none; nothing outside it
   changes. The block is a second `<ossec_config>` root holding the manager
   (`<client><server>`), `<enrollment><enabled>no</enabled></enrollment>`
   (no enrolment through port 1515), the three labels and, with
   `audit_file`, a `<localfile>` for the device audit file with
   `log_format` json and `only-future-events` no. Values are checked as
   above and XML-escaped. The file is written to a new file in the same
   folder and renamed over the old one, with the old file's owner, group and
   mode (Windows: the old file's security descriptor). Unchanged text is
   not written.
7. With `enrolment`, writes `client.keys` as the single line
   `<agent_id> <agent_name> any <key>`, the same way, owner `root`, group
   `wazuh`, mode 0640 on Linux. When the file holds that line already,
   nothing is written.
8. Starts the service (`WazuhSvc` on Windows, `wazuh-agent` through
   systemd, else `wazuh-control`), restarting it when the block or the keys
   changed.
9. Waits up to 90 seconds (within the job's time) for `status='connected'`
   in the agent's state file. Not connected by then: status `error`, code
   `not_connected`, with the report.

A second `ensure` with the same job changes nothing: the result has an
empty `changes` list.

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
| `error` | `code` says why: `invalid_job`, `unsupported_action`, `no_package`, `package_newer_than_manager`, `agent_newer_than_manager`, `agent_not_managed`, `enrolment_missing`, `download_failed`, `download_too_large`, `hash_mismatch`, `install_failed`, `config_failed`, `keys_failed`, `service_failed`, `not_connected`. |
| `permission_denied` | `not_elevated`. |
| `unsupported` | `unsupported_os` (macOS in this version). |

`changes` names what this run changed: `installed`, `upgraded`, `config`,
`keys`, `service`. `output` is a sentence for the console and never holds a
key, a path of `client.keys`' contents or anything the package manager
printed about the key.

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
| `supported` | `false` on macOS in this version; the rest is then empty. |
| `readable` | Whether the client could read the agent's files. A client without full rights on Linux can't (`/var/ossec` is `root:wazuh` 0750). |
| `installed` | The service (`WazuhSvc`, `wazuh-agent.service`) or the agent's folder exists. |
| `managed` | NeoDesk's block is in `ossec.conf`. |
| `version` | `VERSION.json` (4.12 and later), else `VERSION="v…"` in `bin/wazuh-control` (Linux) or the `VERSION` file (Windows). |
| `agent_id` | The first field of the first line of `client.keys`, only when it is 3 to 9 digits. Nothing else of the file is read into memory past that field. |
| `manager` | The first `<server>` of NeoDesk's block, else of the file: `address:port`. |
| `service` | `running`, `stopped`, `missing`, `unknown`. |
| `state` | `status` of the agent's state file (`wazuh-agentd.state`, on Windows `wazuh-agent.state`): `connected`, `pending`, `disconnected`; `stopped` when the service doesn't run, `not_installed`, `unknown`. |
| `last_keepalive`, `last_ack` | From the state file, as RFC 3339 UTC, empty when the file has none (4.14.11 leaves `last_keepalive` empty while connected; `last_ack` is set). |
| `error` | A short code when something could not be read: `not_readable`, `keys_unreadable`, `state_unreadable`. |

Never in the report, a result, a log line or an error text: the key, any
field of `client.keys` but the first, `authd.pass`.

### What authenticates the report, and what it can't prove

The report travels in the telemetry of a verified heartbeat: sealed to the
server's key and signed with the device's own key, which the server pinned
when the device enrolled with NeoDesk. So it proves that the NeoDesk client
holding device D's key sent it. It does not prove that it is true: an
administrator of D controls the files the client reads (and the client
itself), so D's report can name any agent id, version and state.

The server therefore takes a report as proof of a link (W60, "reported")
only for an agent whose own data fits D: the agent exists in a connection
whose scope includes D, and either NeoDesk registered that agent for D, or
the agent's name in Wazuh ends in `-<D's device id>` (the name NeoDesk
gives the agents it registers). An administrator of D can't rename an agent
in Wazuh; to make an agent's name fit D, someone has to enrol it under that
name at the manager. Reports of the same agent id from several devices link
at most the one that fits. Version and state from a report are shown as
what the device says; the console's agent state comes from Wazuh.

## The enrolment key

NeoDesk registers the agent with `POST /agents` under the name
`<host name>-<device id>` (the host name reduced to `[A-Za-z0-9_.-]`), puts
it into the connection's agent group when the connection names one, and
reads the key from Wazuh's answer. The key is sealed with the integrations'
Box into the table `wazuh_enrolments` (one row per connection and device,
with the agent id, the run and an expiry of 24 hours, the time the job
waits for its device). The fleet command in the database holds no key: the
server adds `enrolment` while it builds the sealed answer for the device,
and only when the answer is sealed. The row is deleted when the device's
answer reports that agent id, and by a job once it expired. Deleting the row
never needs the key.
