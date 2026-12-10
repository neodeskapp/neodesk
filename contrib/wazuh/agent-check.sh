#!/usr/bin/env bash
# Prove the device audit file end to end with a real Wazuh agent: check.sh
# runs it against each test manager that has the pack installed.
#
#   agent-check.sh <manager container> <Wazuh version> <name prefix>
#
# An agent from Wazuh's image of the same version enrols with the manager
# and reads the NeoDesk app's device audit file at its Linux path
# (/var/lib/neodesk-audit/device-audit.json, log_format json, the folder
# 0750 and the file 0640 as the app makes them) and an authentication log
# (log_format syslog). The script appends the app's own sample line of a
# session to the file and checks the manager's alerts:
#
# - a direct session to the device's own port raises 117916 (the
#   direct-session child of 117094) on that agent, through the device
#   decoder;
# - with neodesk-servers kept (neodesk:maintained and one host), a
#   session through another ID server raises 117908, with the decoded
#   host;
# - a session through the listed server and then gpasswd adding a user
#   to sudo on the same agent raise 117094 and then 117915.
#
# It puts neodesk-servers back afterwards, also when it stops half way,
# and removes the agent, its registration and its network. Its own output and the agent's log must not hold the agent's
# key from client.keys. Exit status 0 when every check passed, 2 when
# Wazuh has no agent image of the version, 1 otherwise.
set -euo pipefail

manager="$1"
version="$2"
prefix="$3"
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
samples="$here/../../neodesk-server/console/wazuh/catalogue/device-events.json"
image="wazuh/wazuh-agent:$version"
agent="$prefix-agent"
net="$prefix-net"
py=/var/ossec/framework/python/bin/python3
lists=/var/ossec/etc/lists
log="$(mktemp)"
failed=0

# The manager's neodesk-servers as it was, once the check changed it
list_saved=""
id=""

# shellcheck disable=SC2317 # run by the trap and at the end
restore_list() {
    [ -n "$list_saved" ] || return 0
    docker exec "$manager" sh -c "cp -p $list_saved $lists/neodesk-servers && rm -f $lists/neodesk-servers.cdb $list_saved" &&
        docker exec "$manager" "$py" /neodesk/neodesk_pack.py reload >/dev/null 2>&1
    local status=$?
    list_saved=""
    return "$status"
}

# shellcheck disable=SC2317 # run by the trap
cleanup() {
    restore_list || true
    if [ -n "$id" ]; then
        docker exec "$manager" /var/ossec/bin/manage_agents -r "$id" >/dev/null 2>&1 || true
    fi
    docker rm -f -v "$agent" >/dev/null 2>&1 || true
    docker network disconnect "$net" "$manager" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    rm -f -- "$log"
}
trap cleanup EXIT

say() { printf '  %s\n' "$*" | tee -a "$log" >&2; }
fail() {
    failed=1
    say "FAILED: $*"
}

if ! docker pull -q "$image" >/dev/null 2>&1; then
    say "Wazuh has no agent image $image: the agent check doesn't run on $version"
    exit 2
fi

docker network create "$net" >/dev/null
docker network connect "$net" "$manager"
docker run -d --name "$agent" --network "$net" -e WAZUH_MANAGER_SERVER="$manager" \
    -e WAZUH_REGISTRATION_SERVER="$manager" -e WAZUH_AGENT_NAME="$agent" "$image" >/dev/null

# agent_id: the id the manager gave the agent once it is active
agent_id() {
    docker exec "$manager" /var/ossec/bin/agent_control -l 2>/dev/null |
        sed -n "s/^ *ID: \([0-9]*\), Name: $agent, .*Active.*/\1/p"
}
for _ in $(seq 60); do
    id="$(agent_id)"
    [ -n "$id" ] && break
    sleep 3
done
if [ -z "$id" ]; then
    docker logs --tail 40 "$agent" 2>&1 | tee -a "$log" >/dev/null
    fail "the agent didn't enrol and connect"
    exit 1
fi
say "agent $id is active"

# The device audit file as the app makes it, and an authentication log
docker exec "$agent" sh -c 'mkdir -p /var/lib/neodesk-audit && chmod 0750 /var/lib/neodesk-audit &&
    touch /var/lib/neodesk-audit/device-audit.json /var/log/neodesk-auth.log &&
    chmod 0640 /var/lib/neodesk-audit/device-audit.json &&
    cat >> /var/ossec/etc/ossec.conf <<XML
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/neodesk-audit/device-audit.json</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/neodesk-auth.log</location>
  </localfile>
</ossec_config>
XML
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
for _ in $(seq 40); do
    docker exec "$agent" grep -q 'Analyzing file: .*/var/lib/neodesk-audit/device-audit.json' /var/ossec/logs/ossec.log 2>/dev/null && break
    sleep 2
done
sleep 5

# session <event id suffix> <rendezvous host:port or ""> : the app's own
# line of a started session; "" makes it a direct session
session() {
    python3 - "$samples" "$1" "$2" <<'PY'
import json, sys
path, suffix, rendezvous = sys.argv[1:]
events = json.load(open(path))["events"]
line = json.loads(next(e["sample"] for e in events if e["type"] == "client.session.started"))
nd = line["neodesk"]
nd["event"]["id"] = "0193a5b0-7e1c-7000-8000-0000000d%04d" % int(suffix)
if rendezvous:
    nd["session"]["rendezvous_server"] = rendezvous
else:
    nd["session"]["route"] = "direct"
    for k in ("rendezvous_server", "relay_server", "ref"):
        nd["session"].pop(k, None)
print(json.dumps(line, separators=(",", ":")))
PY
}

# append <file on the agent> <line>
append() {
    printf '%s\n' "$2" | docker exec -i "$agent" sh -c "cat >> '$1'"
}

# expect <what> <rule id>: the next alert of the agent after the current
# end of alerts.json raises the rule; prints its decoder and decoded hosts
# (alerts.py reads on across the day change, when analysisd links
# alerts.json to the new day's file)
mark() { docker exec "$manager" "$py" -c 'import sys; sys.path.insert(0, "/neodesk"); import alerts; print(alerts.Reader().mark())'; }
expect() {
    local what="$1" rule="$2" from="$3" got
    got="$(docker exec "$manager" "$py" -c '
import json, sys, time
sys.path.insert(0, "/neodesk")
import alerts
reader, agent, rule = alerts.Reader(sys.argv[1]), sys.argv[2], sys.argv[3]
end = time.time() + 60
while time.time() < end:
    for a in reader.read():
        if a.get("agent", {}).get("id") == agent and a["rule"]["id"] == rule:
            print("rule %s decoder %s hosts %s" % (rule, a.get("decoder", {}).get("name"),
                  json.dumps(a.get("data", {}).get("neodesk_hosts"), sort_keys=True)))
            sys.exit(0)
    time.sleep(1)
print("no alert of rule %s from agent %s" % (rule, agent))
sys.exit(1)' "$from" "$id" "$rule" 2>&1)" || { fail "$what: $got"; return 1; }
    say "$what: $got"
    printf '%s\n' "$got"
}

from="$(mark)"
append /var/lib/neodesk-audit/device-audit.json "$(session 1 "")"
if got="$(expect "a direct session" 117916 "$from")"; then
    [[ "$got" == *"decoder neodesk-device"* ]] || fail "a direct session didn't come through the device decoder"
else
    fail "a direct session raised no alert"
fi

# Keep neodesk-servers for the unknown-server rule, then put it back
list_saved="/var/ossec/var/neodesk-servers.$prefix"
docker exec "$manager" sh -c "cp -p $lists/neodesk-servers $list_saved &&
    printf 'neodesk:maintained\ndesk.example.com:server\n' > $lists/neodesk-servers && rm -f $lists/neodesk-servers.cdb"
if docker exec "$manager" "$py" /neodesk/neodesk_pack.py reload >/dev/null 2>&1; then
    from="$(mark)"
    append /var/lib/neodesk-audit/device-audit.json "$(session 2 other.example.net:21116)"
    if got="$(expect "a session through an ID server not in neodesk-servers" 117908 "$from")"; then
        [[ "$got" == *'"rendezvous": "other.example.net"'* ]] || fail "117908 without the decoded host"
    else
        fail "a session through an unknown ID server raised no 117908"
    fi
    from="$(mark)"
    append /var/lib/neodesk-audit/device-audit.json "$(session 3 desk.example.com:21116)"
    expect "a session through the listed ID server" 117094 "$from" >/dev/null || true
    from="$(mark)"
    append /var/log/neodesk-auth.log "Dec  5 10:16:00 pc-01 gpasswd[4245]: user vector-user added by root to group sudo"
    expect "gpasswd adds a user to sudo after the session" 117915 "$from" >/dev/null || true
else
    fail "analysisd didn't reload with neodesk-servers kept"
fi
restore_list || fail "analysisd didn't reload with neodesk-servers put back"

# No key in what this check and the agent wrote: its own messages, the
# container's output and the agent's log
docker logs "$agent" >>"$log" 2>&1 || true
docker exec "$agent" cat /var/ossec/logs/ossec.log >>"$log" 2>/dev/null || true
key="$(docker exec "$manager" sh -c "awk -v id='$id' '\$1 == id {print \$4}' /var/ossec/etc/client.keys")"
if [ -z "$key" ]; then
    fail "the agent's key isn't in client.keys to scan for"
elif grep -qF -- "$key" "$log"; then
    fail "the output holds the agent's key"
else
    say "the output holds no agent key"
fi
exit "$failed"
