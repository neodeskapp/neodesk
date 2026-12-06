"""Check the content pack on a Wazuh 4.x manager and reload its rules.

Runs on the manager with Wazuh's own Python (standard library only):

    /var/ossec/framework/python/bin/python3 analysisd.py logtest \
        --vectors neodesk_vectors.jsonl --base 117000 [--quiet]
    /var/ossec/framework/python/bin/python3 analysisd.py reload

logtest sends every vector through analysisd's logtest socket
(queue/sockets/logtest), the same socket wazuh-logtest and the API's
PUT /logtest use, with one session for all vectors. A new session reads
the rule and decoder files as they are on disk, so it checks a pack
before analysisd itself loads it. Each vector goes in twice:

- json: the event line as the Wazuh agent reads it from a file
  (log_format json) and as POST /events delivers it. Wazuh's JSON decoder
  takes it.
- syslog: the same line in an RFC 3164 frame of the program neodesk, as
  remoted hands it on after taking off the <PRI>. The pack's decoder
  neodesk takes it.

For each it checks the decoder, the rule id (base plus the vector's
offset), the level, the groups, the compliance tags and the MITRE ids. A
vector with offset -1 must reach no rule of the pack. Every failure names
the vector, what it expected and what Wazuh answered. Exit status 0 when
every vector passed, 1 when one failed, 2 when logtest couldn't be asked.

reload asks analysisd to load the rules and decoders again
(queue/sockets/analysis, command reload-ruleset), which Wazuh 4.13 and
later can do without a restart; the API's PUT /manager/analysisd/reload
sends the same. Exit status 0 when analysisd took it, 1 when it refused
(its errors are printed), 2 when it couldn't be asked.
"""

import argparse
import json
import os
import socket
import struct
import sys
import time

SOCKET = "/var/ossec/queue/sockets/logtest"
ANALYSIS_SOCKET = "/var/ossec/queue/sockets/analysis"
SYSLOG_HEADER = "Dec  5 10:15:00 desk-01 neodesk: "
COMPLIANCE = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc")
SIZE = 1000


class LogtestError(Exception):
    pass


def ask(path, request, data_only=True):
    """One request on a socket of analysisd: a 4-byte little-endian
    length, then the JSON, both ways."""
    data = json.dumps(request).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(path)
        s.sendall(struct.pack("<I", len(data)) + data)
        head = b""
        while len(head) < 4:
            chunk = s.recv(4 - len(head))
            if not chunk:
                raise LogtestError("logtest closed the connection")
            head += chunk
        size = struct.unpack("<I", head)[0]
        body = b""
        while len(body) < size:
            chunk = s.recv(min(65536, size - len(body)))
            if not chunk:
                raise LogtestError("logtest closed the connection")
            body += chunk
    answer = json.loads(body)
    if not data_only:
        return answer
    if answer.get("error", 0) != 0:
        raise LogtestError("logtest error %s: %s" % (answer.get("error"), answer.get("message")))
    return answer["data"]


class Session:
    def __init__(self, path):
        self.path = path
        self.token = None

    def process(self, event, log_format, location):
        params = {"event": event, "log_format": log_format, "location": location}
        if self.token:
            params["token"] = self.token
        data = ask(self.path, {"version": 1, "origin": {"name": "neodesk", "module": "pack"},
                               "command": "log_processing", "parameters": params})
        self.token = data.get("token", self.token)
        return data.get("output", {})

    def close(self):
        if self.token:
            try:
                ask(self.path, {"version": 1, "origin": {"name": "neodesk", "module": "pack"},
                                "command": "remove_session", "parameters": {"token": self.token}})
            except (LogtestError, OSError):
                pass


def describe(rule, decoder):
    if not rule:
        return "no rule, decoder %s" % (decoder or "none")
    parts = ["rule %s level %s groups %s" % (rule.get("id"), rule.get("level"), rule.get("groups", []))]
    for key in COMPLIANCE:
        if rule.get(key):
            parts.append("%s %s" % (key, rule[key]))
    if rule.get("mitre", {}).get("id"):
        parts.append("mitre %s" % rule["mitre"]["id"])
    parts.append("decoder %s" % (decoder or "none"))
    return ", ".join(parts)


def expected(v, base, decoder):
    if v["offset"] < 0:
        return "no rule from %d to %d, decoder %s" % (base, base + SIZE - 1, decoder)
    parts = ["rule %d level %d groups %s" % (base + v["offset"], v["level"], v["groups"])]
    for key in COMPLIANCE:
        if v.get(key):
            parts.append("%s %s" % (key, v[key]))
    if v.get("mitre"):
        parts.append("mitre %s" % v["mitre"])
    parts.append("decoder %s" % decoder)
    return ", ".join(parts)


def check(v, out, base, decoder):
    """What is wrong with Wazuh's answer to a vector, or None."""
    rule = out.get("rule")
    got_decoder = out.get("decoder", {}).get("name")
    ok = got_decoder == decoder
    if v["offset"] < 0:
        ok = ok and (not rule or not base <= int(rule.get("id", 0)) < base + SIZE)
    else:
        ok = ok and bool(rule)
        if ok:
            ok = (str(rule.get("id")) == str(base + v["offset"])
                  and int(rule.get("level", -1)) == v["level"]
                  and list(rule.get("groups", [])) == v["groups"]
                  and all(list(rule.get(k, [])) == v.get(k, []) for k in COMPLIANCE)
                  and list(rule.get("mitre", {}).get("id", [])) == v.get("mitre", []))
    if ok:
        return None
    return "want %s; Wazuh answered %s" % (expected(v, base, decoder), describe(rule, got_decoder))


def reload(args):
    try:
        answer = ask(args.socket, {"version": 1, "origin": {"module": "neodesk-pack"}, "command": "reload-ruleset"},
                     data_only=False)
    except (LogtestError, OSError, ValueError) as e:
        print("analysisd.py: can't ask analysisd to reload: %s" % e, file=sys.stderr)
        return 2
    data = answer.get("data") or []
    if isinstance(data, str):
        data = [data]
    if answer.get("error", 1) != 0:
        print("analysisd refused to reload: %s" % ("; ".join(data) or answer.get("message", "no reason given")),
              file=sys.stderr)
        return 1
    for w in data:
        print("analysisd: warning: %s" % w)
    print("analysisd reloaded the rules and decoders")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    lt = sub.add_parser("logtest", help="send every vector through logtest and check the rules")
    lt.add_argument("--vectors", required=True)
    lt.add_argument("--base", type=int, default=117000)
    lt.add_argument("--socket", default=SOCKET)
    lt.add_argument("--modes", default="json,syslog", help="json, syslog or both, comma separated")
    lt.add_argument("--quiet", action="store_true", help="print failures and the summary only")
    lt.add_argument("--max-failures", type=int, default=40, help="print at most this many failures per mode")
    rl = sub.add_parser("reload", help="have analysisd load the rules and decoders again (Wazuh 4.13 and later)")
    rl.add_argument("--socket", default=ANALYSIS_SOCKET)
    args = p.parse_args()
    if args.command == "reload":
        return reload(args)
    return logtest(args)


def logtest(args):
    with open(args.vectors, encoding="utf-8") as f:
        vectors = [json.loads(line) for line in f if line.strip()]
    if not vectors:
        print("analysisd.py: no vectors in %s" % args.vectors, file=sys.stderr)
        return 2
    modes = {
        "json": ("json", "json", "/var/lib/neodesk/wazuh/neodesk.json", lambda e: e),
        "syslog": ("syslog", "neodesk", "198.51.100.10", lambda e: SYSLOG_HEADER + e),
    }
    wanted = [m.strip() for m in args.modes.split(",") if m.strip()]
    for m in wanted:
        if m not in modes:
            print("analysisd.py: unknown mode %s" % m, file=sys.stderr)
            return 2

    session = Session(args.socket)
    failed = 0
    start = time.monotonic()
    try:
        for m in wanted:
            log_format, decoder, location, frame = modes[m]
            failed_here = 0
            for v in vectors:
                out = session.process(frame(v["event"]), log_format, location)
                problem = check(v, out, args.base, decoder)
                if problem:
                    failed_here += 1
                    if failed_here <= args.max_failures:
                        print("FAIL [%s] %s: %s" % (m, v["name"], problem))
                elif not args.quiet:
                    print("ok   [%s] %s" % (m, v["name"]))
            if failed_here > args.max_failures:
                print("FAIL [%s] and %d more" % (m, failed_here - args.max_failures))
            failed += failed_here
    except (LogtestError, OSError, ValueError) as e:
        print("analysisd.py: %s" % e, file=sys.stderr)
        return 2
    finally:
        session.close()
    took = time.monotonic() - start
    total = len(vectors) * len(wanted)
    print("logtest: %d of %d checks passed (%d vectors, %s) in %.1fs"
          % (total - failed, total, len(vectors), " and ".join(wanted), took))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
