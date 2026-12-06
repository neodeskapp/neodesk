"""Deliver every row vector of the pack to a Wazuh 4.x manager the real
way and check the alerts it writes. check.sh runs it in the test manager:

    /var/ossec/framework/python/bin/python3 deliver.py \
        --vectors neodesk_vectors.jsonl --base 117000 \
        --file /var/lib/neodesk/neodesk.json --syslog 127.0.0.1:514

Each event goes in twice:

- file: appended to a file the manager's logcollector reads with
  log_format json, as the Wazuh agent on a NeoDesk host reads NeoDesk's
  file.
- syslog: sent over TCP to the manager's syslog receiver in the frame
  NeoDesk's syslog target writes, <PRI> and RFC 3164 header included,
  one event per line.

Then it reads the new lines of alerts.json and checks that each event
raised its rule, through Wazuh's JSON decoder for the file and the pack's
decoder for syslog. Logtest (analysisd.py) checks more cases; this checks
that the two ways of arrival reach analysisd as logtest assumes. Exit
status 0 when every event raised its rule, 1 otherwise.
"""

import argparse
import json
import os
import socket
import sys
import time

ALERTS = "/var/ossec/logs/alerts/alerts.json"
FRAME = "<134>Dec  5 10:15:00 desk-01 neodesk: "


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--vectors", required=True)
    p.add_argument("--base", type=int, default=117000)
    p.add_argument("--file", required=True, help="the file the manager reads with log_format json")
    p.add_argument("--syslog", required=True, help="host:port of the manager's TCP syslog receiver")
    p.add_argument("--timeout", type=float, default=120)
    p.add_argument("--max-failures", type=int, default=40, help="print at most this many failures")
    args = p.parse_args()

    with open(args.vectors, encoding="utf-8") as f:
        vectors = [v for v in (json.loads(line) for line in f if line.strip()) if v["case"] == "row"]
    by_id = {}
    for v in vectors:
        event_id = json.loads(v["event"])["neodesk"]["event"]["id"]
        if event_id in by_id:
            print("deliver.py: event id %s twice (%s, %s)" % (event_id, by_id[event_id]["name"], v["name"]), file=sys.stderr)
            return 2
        by_id[event_id] = v

    start = os.path.getsize(ALERTS) if os.path.exists(ALERTS) else 0
    began = time.monotonic()
    with open(args.file, "a", encoding="utf-8") as f:
        for v in vectors:
            f.write(v["event"] + "\n")
    host, port = args.syslog.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=30) as s:
        for v in vectors:
            s.sendall((FRAME + v["event"] + "\n").encode())

    want = {(way, i) for i in by_id for way in ("file", "syslog")}
    got = {}
    pos = start
    rest = b""
    deadline = time.monotonic() + args.timeout
    while want - got.keys() and time.monotonic() < deadline:
        time.sleep(1)
        with open(ALERTS, "rb") as f:
            f.seek(pos)
            chunk = f.read()
            pos += len(chunk)
        lines = (rest + chunk).split(b"\n")
        rest = lines.pop()
        for line in lines:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            event_id = a.get("data", {}).get("neodesk", {}).get("event", {}).get("id")
            if event_id not in by_id:
                continue
            way = "file" if a.get("location") == args.file else "syslog"
            got.setdefault((way, event_id), []).append(a)

    failed = 0
    lines_out = []
    for way, event_id in sorted(want):
        v = by_id[event_id]
        alerts = got.get((way, event_id))
        decoder = "json" if way == "file" else "neodesk"
        expected = "rule %d level %d, decoder %s" % (args.base + v["offset"], v["level"], decoder)
        if not alerts:
            failed += 1
            lines_out.append("FAIL [%s] %s: want %s; no alert arrived" % (way, v["name"], expected))
            continue
        a = alerts[0]
        rule, dec = a.get("rule", {}), a.get("decoder", {}).get("name")
        if (len(alerts) != 1 or str(rule.get("id")) != str(args.base + v["offset"])
                or int(rule.get("level", -1)) != v["level"] or dec != decoder
                or list(rule.get("groups", [])) != v["groups"]):
            failed += 1
            lines_out.append("FAIL [%s] %s: want %s, groups %s; Wazuh wrote %d alert(s), the first rule %s level %s groups %s, decoder %s"
                  % (way, v["name"], expected, v["groups"], len(alerts), rule.get("id"), rule.get("level"),
                     rule.get("groups"), dec))
    for line in lines_out[:args.max_failures]:
        print(line)
    if len(lines_out) > args.max_failures:
        print("FAIL and %d more" % (len(lines_out) - args.max_failures))
    print("deliver: %d of %d events raised their rule through the file and syslog in %.1fs"
          % (len(want) - failed, len(want), time.monotonic() - began))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
