"""Check the correlation rules where the sequences can't: with a site's
own rules that replace them (overwrite="yes"), as the README tells people
to change or switch one off. check.sh runs it in the test manager with
the pack installed:

    /var/ossec/framework/python/bin/python3 overrides.py --pack /neodesk/pack

- The working hours of 117904 and the days of 117905, replaced by hours
  around the manager's clock and away from it, and by today and another
  day: the rule that holds is the one Wazuh raises, whatever the time
  of the run (the sequences can only take the clock as it is).
- 117906 switched off with a condition no event meets: a session to a
  critical device raises the session's own rule.
- 117900 with a time frame of 2 seconds: five failed sign-ins, a pause of
  4 seconds, and the sixth raises nothing; without the pause it raises
  117900. Logtest has no clock of its own, so this is how events outside
  a time frame are tried. Wazuh compares whole seconds: after a pause of
  3 seconds the five still counted (4.14.11).

analysisd takes the weekday from when it last received anything on its
queue socket, and logtest events don't arrive there (see clock.py). So
each case first sends one line into the queue: after midnight, on a
manager that got nothing since, 117905 would otherwise see yesterday.

It writes etc/rules/local_rules.xml and etc/lists/neodesk-critical-devices
and neodesk-work-hours for each case and puts them back after. Exit
status 0 when every case raised the rule it should.
"""

import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import neodesk_pack as n  # noqa: E402
from clock import nudge  # noqa: E402

RULES = "/var/ossec/etc/rules"
LISTS = "/var/ossec/etc/lists"
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")


def rule_text(pack, rule_id):
    text = open(os.path.join(pack, n.CORRELATION)).read()
    m = re.search(r'  <rule id="%d"[^>]*>.*?</rule>\n' % rule_id, text, re.S)
    if not m:
        raise SystemExit("overrides.py: no rule %d in the pack" % rule_id)
    return m.group(0)


def overwrite(text, **change):
    """A rule of the pack as a site's overwrite: overwrite="yes" and
    elements or attributes changed."""
    text = text.replace(">", ' overwrite="yes">', 1)
    for key, value in change.items():
        if key in ("frequency", "timeframe"):
            text = re.sub(r'%s="\d+"' % key, '%s="%s"' % (key, value), text, count=1)
        elif key == "off":
            text = text.replace("    <description>", '    <field name="integration" type="pcre2">^off\\z</field>\n    <description>', 1)
        else:
            text = re.sub(r"<%s>[^<]*</%s>" % (key, key), "<%s>%s</%s>" % (key, value, key), text, count=1)
    return text


def write(path, data):
    with open(path, "w") as f:
        f.write(data)
    os.chown(path, 0, os.stat(os.path.dirname(path)).st_gid)
    os.chmod(path, 0o660)


def event(kind, ip="203.0.113.99", device="vector-override-device"):
    if kind == "session":
        nd = {"event": {"type": "session.started", "category": "session", "action": "session_started"},
              "device": {"id": device}, "actor": {"name": "vector-override"}}
    else:
        nd = {"event": {"type": "signin.failed", "category": "signin", "action": "login_failed"},
              "actor": {"ip": ip}, "audit": {"action": "login_failed", "seq": 1, "hash": "ab" * 32}}
    nd["schema"] = 1
    nd["event"].update({"id": "x", "outcome": "success", "severity": "info", "time": "2026-12-05T10:15:00.123Z",
                        "origin": "server", "source": "neodesk"})
    nd["server"] = {"url": "https://desk.example.com", "instance": "nd-1"}
    return json.dumps({"integration": "neodesk", "neodesk": nd})


def rule_of(session, line):
    out = session.process(line, "json", "/var/lib/neodesk/wazuh/neodesk.json")
    return int(out.get("rule", {}).get("id", 0))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--pack", required=True)
    p.add_argument("--base", type=int, default=117000)
    args = p.parse_args()
    b = args.base
    keep = {}
    for path in (os.path.join(RULES, "local_rules.xml"), os.path.join(LISTS, "neodesk-critical-devices"),
                 os.path.join(LISTS, "neodesk-work-hours")):
        keep[path] = open(path).read() if os.path.exists(path) else None
    # Away from a full hour, so "around now" and "away from now" hold for the whole case
    while time.localtime().tm_min in (58, 59, 0, 1):
        time.sleep(30)
    now = time.localtime()
    h = now.tm_hour
    around = "!%02d:00 - %02d:%s" % (h, h + 1 if h < 23 else 23, "00" if h < 23 else "59")  # outside of now's hour: not now
    away_start = (h + 3) % 22
    away = "!%02d:00 - %02d:00" % (away_start, away_start + 1)  # outside of an hour that isn't now's: now
    today, other = DAYS[now.tm_wday], DAYS[(now.tm_wday + 3) % 7]
    hours, days = rule_text(args.pack, b + 904), rule_text(args.pack, b + 905)
    critical, burst = rule_text(args.pack, b + 906), rule_text(args.pack, b + 900)
    cases = [
        ("117904 with hours that hold now, 117905 with another day", [overwrite(hours, time=away), overwrite(days, weekday=other)],
         [("session", b + 904)]),
        ("117904 with hours that don't hold now, 117905 with today", [overwrite(hours, time=around), overwrite(days, weekday=today)],
         [("session", b + 905)]),
        ("117904 and 117905 with hours and a day that don't hold now", [overwrite(hours, time=around), overwrite(days, weekday=other)],
         [("session", b + 63)]),
        ("117906 switched off", [overwrite(critical, off=True), overwrite(hours, time=around), overwrite(days, weekday=other)],
         [("critical", b + 63)]),
        ("117900 with a time frame of 2 s, six failures in a row", [overwrite(burst, timeframe=2)],
         [("fail", None)] * 5 + [("fail", b + 900)]),
        ("117900 with a time frame of 2 s, a pause of 4 s before the sixth failure", [overwrite(burst, timeframe=2)],
         [("fail", None)] * 5 + [("pause", None), ("fail", b + 440)]),
    ]
    failed = 0
    try:
        write(os.path.join(LISTS, "neodesk-work-hours"), "vector-override-device:Front desk\n")
        write(os.path.join(LISTS, "neodesk-critical-devices"), "vector-override-critical:Domain controller\n")
        for name, rules, steps in cases:
            write(os.path.join(RULES, "local_rules.xml"), '<group name="local,">\n%s</group>\n' % "".join(rules))
            for f in ("neodesk-work-hours.cdb", "neodesk-critical-devices.cdb"):
                if os.path.exists(os.path.join(LISTS, f)):
                    os.unlink(os.path.join(LISTS, f))
            nudge()
            s = n.Session("/var/ossec/queue/sockets/logtest")
            problem = None
            try:
                for kind, want in steps:
                    if kind == "pause":
                        time.sleep(4)
                        continue
                    line = event("session", device="vector-override-critical") if kind == "critical" else event(
                        "session") if kind == "session" else event("fail")
                    got = rule_of(s, line)
                    if want is not None and got != want:
                        problem = "want rule %d, Wazuh answered %d" % (want, got)
                        break
                    if want is None and got in (b + 900,):
                        problem = "rule %d before the last step" % got
                        break
            finally:
                s.close()
            if problem:
                failed += 1
                print("FAIL %s: %s" % (name, problem))
            else:
                print("ok   %s" % name)
    finally:
        for path, data in keep.items():
            if data is None:
                if os.path.exists(path):
                    os.unlink(path)
            else:
                write(path, data)
        for f in ("neodesk-work-hours.cdb", "neodesk-critical-devices.cdb"):
            if os.path.exists(os.path.join(LISTS, f)):
                os.unlink(os.path.join(LISTS, f))
    print("overrides: %d of %d cases passed (clock %s %02d:%02d)" % (len(cases) - failed, len(cases), today, now.tm_hour, now.tm_min))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
