"""Check that alerts.py reads alerts.json across the day change. check.sh
runs it last in a test manager whose processes have test-clock.so
preloaded:

    /var/ossec/framework/python/bin/python3 daychange.py

It puts the manager's clock shortly before midnight, sends one line first so
analysisd takes that day (it keeps the day of the last thing it received,
which after clock.py can be another day's), and then sends a line Wazuh's
own sshd rules answer into analysisd's queue once a second, from a new
agent id each time, until well after midnight. At the day change analysisd
links alerts.json to the new day's file, and monitord soon compresses the
old day's file. Every alert must reach a reader started before the first
line, and a reader made afterwards from a mark taken after the first, as
agent-check.sh makes them. It puts the clock back at the end.

Exit status 0 when both readers got every alert and the day changed.
"""

import calendar
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from alerts import Reader  # noqa: E402
from clock import current_offset, set_offset  # noqa: E402

QUEUE = "/var/ossec/queue/sockets/queue"
LINE = "Dec 10 00:00:00 neodesk-daychange sshd[4711]: Invalid user neodesk-daychange from 192.0.2.11 port 4711"
BEFORE, AFTER = 20, 25


def agents_in(alerts, sent):
    return {a.get("agent", {}).get("id") for a in alerts} & sent


def main():
    real_now = time.time() - current_offset()
    lt = time.localtime(real_now)
    tz = calendar.timegm(lt) - int(real_now)
    # A day 30 days on, which clock.py's moves never reach: monitord
    # compresses a day's file when the day ends, and a day the clock came
    # back to would end twice.
    midnight = calendar.timegm((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, 0)) - tz + 31 * 86400
    reader = Reader()
    sent, got = set(), set()
    try:
        set_offset(midnight - BEFORE - real_now)
        time.sleep(1.5)  # test-clock.so reads its offset at most once a second
        print("  the manager's clock says %s" % time.strftime("%Y-%m-%d %H:%M:%S"), flush=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.connect(QUEUE)
        first = {"499"}
        sock.send(("1:[499] (neodesk-daychange-499) any->/var/log/auth.log:%s" % LINE).encode())
        end = time.monotonic() + 60
        while not agents_in(reader.read(), first) and time.monotonic() < end:
            time.sleep(0.2)
        if time.monotonic() >= end:
            print("FAIL analysisd raised no alert for the first line in 60 s")
            return 1
        # analysisd writes that alert to the file it had and moves to the
        # day's file within a second (its log rotation thread)
        time.sleep(2.5)
        reader.read()
        mark = reader.mark()
        for i in range(BEFORE - 5 + AFTER):
            agent = "%03d" % (500 + i)
            sock.send(("1:[%s] (neodesk-daychange-%s) any->/var/log/auth.log:%s" % (agent, agent, LINE)).encode())
            sent.add(agent)
            got |= agents_in(reader.read(), sent)
            time.sleep(1)
        end = time.monotonic() + 60
        while got != sent and time.monotonic() < end:
            got |= agents_in(reader.read(), sent)
            time.sleep(0.5)
        moved = mark.split(":")[0] != reader.mark().split(":")[0]
        old = mark.split(":", 2)[2]
        # give monitord time to compress the old day's file, so the mark
        # is read from the .json.gz when it does
        end = time.monotonic() + 30
        while old and os.path.exists(old) and time.monotonic() < end:
            time.sleep(1)
        from_mark = agents_in(Reader(mark).read(), sent)
        state = "compressed" if old and not os.path.exists(old) and os.path.exists(old + ".gz") else "not compressed"
    finally:
        set_offset(None)
    failed = 0
    if not moved:
        failed += 1
        print("FAIL alerts.json still names the same file after midnight on the manager's clock")
    for name, agents in (("the reader started before", got), ("the reader made from the mark", from_mark)):
        if agents != sent:
            failed += 1
            print("FAIL %s got %d of %d alerts; missing agents %s" % (name, len(agents), len(sent), ", ".join(sorted(sent - agents))))
        else:
            print("ok   %s got all %d alerts across the day change (the old day's file %s)" % (name, len(sent), state))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
