"""Check the pack's endpoint rules on a Wazuh 4.x manager the way agents
reach it. check.sh runs it in the test manager:

    /var/ossec/framework/python/bin/python3 endpoint.py \
        --sequences neodesk_sequences.jsonl --base 117000

The endpoint rules that hang on Wazuh's own rules (a new administrator,
a cleared log, protection switched off soon after a session the device
let in) can't be checked with logtest: logtest has no way to send a
Windows event, which the manager decodes from the queue an agent sends
it on. So each sequence of those rules (the ones marked queue) goes
through analysisd's own event socket, step by step, as the events of
agents: a line of the device audit file on the queue of a file, a
Windows event on the queue of an event channel, a Linux log line on the
queue of a file. Each sequence gets agent ids of its own, so sequences
can't see each other's sessions, and a step's agent "b" is another agent
than its "a". After each step the script waits for that agent's next
alert in alerts.json and checks it: the pack's rule by id, level, groups
and MITRE ids, or Wazuh's own rule by its id.

A sequence that names lists (the unknown-server rules) runs with exactly
those lists: the script writes them, has analysisd load them (a reload
from 4.13, a restart before) and puts the lists back at the end.

With --absent it checks a manager whose ruleset leaves out the Wazuh
rules some endpoint rules hang on: those rules must never answer, and
every other sequence still passes. A rule whose sequences name a
min_wazuh newer than the manager is treated the same way: that Wazuh
lacks the rules it hangs on.

Exit status 0 when every check passed, 1 otherwise.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time

ALERTS = "/var/ossec/logs/alerts/alerts.json"
QUEUE = "/var/ossec/queue/sockets/queue"
LISTS = "/var/ossec/etc/lists"
HERE = os.path.dirname(os.path.abspath(__file__))


def load_lists():
    """Have analysisd read the lists again: a reload from 4.13, else a
    restart; then wait until its event socket takes messages."""
    reload = subprocess.run([sys.executable, os.path.join(HERE, "neodesk_pack.py"), "reload"],
                            capture_output=True, text=True, timeout=300)
    if reload.returncode != 0:
        subprocess.run(["/var/ossec/bin/wazuh-control", "restart"], capture_output=True, timeout=600)
    end = time.monotonic() + 300
    while time.monotonic() < end:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            s.connect(QUEUE)
            s.close()
            time.sleep(5)
            return
        except OSError:
            time.sleep(2)
    raise SystemExit("endpoint: analysisd didn't come back after loading the lists")


def write_lists(lists):
    """Write each named list with exactly its lines and drop its .cdb."""
    for name, lines in lists.items():
        with open(os.path.join(LISTS, name), "w") as f:
            f.write("".join(line + "\n" for line in lines))
        try:
            os.remove(os.path.join(LISTS, name + ".cdb"))
        except FileNotFoundError:
            pass


def new_alerts(pos):
    """Alerts written to alerts.json from byte pos on: (alerts, new pos)."""
    with open(ALERTS, "rb") as f:
        f.seek(pos)
        data = f.read()
    end = data.rfind(b"\n") + 1
    out = []
    for line in data[:end].splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out, pos + end


def alerts_end():
    with open(ALERTS, "rb") as f:
        f.seek(0, 2)
        return f.tell()


def wait_for(agent, pos, timeout):
    """The first alert of an agent after pos, or None after timeout."""
    end = time.monotonic() + timeout
    while True:
        alerts, pos = new_alerts(pos)
        for a in alerts:
            if a.get("agent", {}).get("id") == agent:
                return a, pos
        if time.monotonic() > end:
            return None, pos
        time.sleep(0.2)


def manager_version():
    """The manager's version as a tuple, (0,) when it can't be read."""
    try:
        out = subprocess.run(["/var/ossec/bin/wazuh-control", "info", "-v"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return (0,)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else (0,)


def describe(a):
    if a is None:
        return "no alert"
    r = a.get("rule", {})
    return "rule %s level %s groups %s mitre %s, decoder %s" % (
        r.get("id"), r.get("level"), r.get("groups"), r.get("mitre", {}).get("id", []), a.get("decoder", {}).get("name"))


def check(step, a, base, absent):
    """A problem with the alert of a step, or None."""
    if step.get("stock_rule"):
        want = step["stock_rule"]
        if a is None or int(a["rule"]["id"]) != want:
            return "want Wazuh's rule %d; Wazuh wrote %s" % (want, describe(a))
        return None
    want = base + step["offset"]
    if a is None:
        return "want rule %d; Wazuh wrote no alert" % want
    r = a["rule"]
    got = int(r["id"])
    if got != want or int(r.get("level", -1)) != step["level"] or list(r.get("groups", [])) != step["groups"] \
            or list(r.get("mitre", {}).get("id", [])) != step.get("mitre", []):
        return "want rule %d level %d groups %s mitre %s; Wazuh wrote %s" % (
            want, step["level"], step["groups"], step.get("mitre", []), describe(a))
    if step.get("decoder") and a.get("decoder", {}).get("name") != step["decoder"]:
        return "want decoder %s; Wazuh wrote %s" % (step["decoder"], describe(a))
    return None


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--sequences", required=True)
    p.add_argument("--base", type=int, default=117000)
    p.add_argument("--absent", default="",
                   help="offsets of endpoint rules whose Wazuh parents the ruleset leaves out, comma-separated: "
                        "they must never answer")
    p.add_argument("--timeout", type=float, default=30)
    p.add_argument("--quiet-timeout", type=float, default=8,
                   help="how long to wait for an alert a rule that must never answer could raise")
    args = p.parse_args()
    absent = {int(x) for x in args.absent.split(",") if x.strip()}
    seqs = [json.loads(l) for l in open(args.sequences, encoding="utf-8") if l.strip()]
    seqs = [s for s in seqs if s.get("queue")]
    version = manager_version()
    for s in seqs:
        need = tuple(int(x) for x in s.get("min_wazuh", "0.0.0").split("."))
        if version < need:
            absent.add(s["rule"])
    if absent:
        print("endpoint: rules %s must never answer (their Wazuh rules are left out or newer than %s)"
              % (", ".join(str(args.base + r) for r in sorted(absent)), ".".join(map(str, version))))
    if not seqs:
        print("endpoint: no sequences go through the queue")
        return 1
    # Sequences without lists first, then each set of lists in turn
    seqs.sort(key=lambda s: json.dumps(s.get("lists"), sort_keys=True) if s.get("lists") is not None else "")
    originals = {}
    current = None
    sock = None
    failed, began = 0, time.monotonic()
    pos = alerts_end()
    for n, seq in enumerate(seqs):
        want = seq.get("lists")
        if want is not None and want != current:
            for name in want:
                if name not in originals:
                    originals[name] = open(os.path.join(LISTS, name)).read()
            write_lists(want)
            load_lists()
            current = want
            sock = None
            pos = alerts_end()
        if sock is None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sock.connect(QUEUE)
        agents = {"a": "%03d" % (200 + 2 * n), "b": "%03d" % (201 + 2 * n)}
        problem = None
        for i, step in enumerate(seq["steps"]):
            agent = agents[step["agent"]]
            location = "[%s] (vector-agent-%s) any->%s" % (agent, agent, step["location"])
            sock.send(("%s:%s:%s" % (step["queue_type"], location, step["event"])).encode("utf-8"))
            a, pos = wait_for(agent, pos, args.quiet_timeout if seq["rule"] in absent else args.timeout)
            if seq["rule"] in absent:
                # the rule's Wazuh parent is left out: nothing of the
                # endpoint rule may answer, whatever the step expects
                if a is not None and int(a["rule"]["id"]) == args.base + seq["rule"]:
                    problem = "step %d: rule %d answered, but its Wazuh parent is left out" % (i + 1, args.base + seq["rule"])
                    break
                continue
            problem = check(step, a, args.base, absent)
            if problem:
                problem = "step %d: %s" % (i + 1, problem)
                break
        if problem:
            failed += 1
            print("FAIL %s, %s" % (seq["name"], problem))
        else:
            print("ok   %s" % seq["name"])
    if originals:
        write_lists({name: text.splitlines() for name, text in originals.items()})
        load_lists()
    print("endpoint: %d of %d sequences passed through the manager's queue in %.1fs"
          % (len(seqs) - failed, len(seqs), time.monotonic() - began), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
