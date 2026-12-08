"""Sample events and expected alert metadata for the live dashboard check."""

import itertools
import json
from datetime import datetime, timezone
from uuid import uuid4
from xml.etree import ElementTree

BATCHES = 5
BATCH_SECONDS = 28
DEVICES = ("Reception", "Finance laptop", "Warehouse PC", "Print server", "Support laptop", "Office kiosk")
ACCOUNTS = ("Ava", "Mika", "Samir", "Nora", "Jules")
INSTALLATIONS = ("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002")


def json_lines(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file]


def heartbeat_sample(pack):
    vector = next(v for v in json_lines(pack / "neodesk_vectors.jsonl")
                  if v["name"] == "event integration.heartbeat")
    base = json.loads((pack / "manifest.json").read_text())["base"]
    event = json.loads(vector["event"])
    event["neodesk"]["server"]["instance"] = INSTALLATIONS[0]
    # A server without a console address: the encoder leaves server.url out.
    del event["neodesk"]["server"]["url"]
    return event, {"data": event, "rule": {
        "id": str(base + vector["offset"]), "groups": vector["groups"], "level": vector["level"],
    }}


def batches(pack):
    base = json.loads((pack / "manifest.json").read_text())["base"]
    rules = {}
    for filename in ("0011-neodesk_rules.xml", "0012-neodesk_correlation.xml"):
        for rule in ElementTree.parse(pack / filename).findall("./rule"):
            rules[rule.attrib["id"]] = rule.findtext("description")
    vectors = [v for v in json_lines(pack / "neodesk_vectors.jsonl") if v["case"] == "row"]
    by_type = {v["name"]: v for v in vectors}
    sequences = {}
    for seq in json_lines(pack / "neodesk_sequences.jsonl"):
        # Only the correlation rules of the files read above: the endpoint
        # rules' sequences are agents' events (a Windows event, a log line)
        if str(base + seq["rule"]) not in rules or seq.get("queue"):
            continue
        if seq["fires"] and not any(step.get("clocks") for step in seq["steps"]):
            sequences.setdefault(seq["rule"], seq["steps"])

    serial = itertools.count(1)
    run = uuid4().hex[:8]

    def sample(vector, batch, series=None):
        event = json.loads(vector["event"])
        neo = event["neodesk"]
        n = next(serial)
        style = n if series is None else batch + series
        neo["event"]["id"] = f"evt_{run}-0000-7000-8000-{n:012d}"
        neo["server"]["instance"] = INSTALLATIONS[style % len(INSTALLATIONS)]
        hostname = "desk" if style % 2 == 0 else "support"
        neo["server"].update(url=f"https://{hostname}.example.com", name="NeoDesk " + hostname)
        for obj in (neo, neo.get("device", {})):
            if "link" in obj:
                obj["link"] = obj["link"].replace("desk.example.com", f"{hostname}.example.com")
        if actor := neo.get("actor"):
            if "name" in actor:
                actor["name"] = ACCOUNTS[style % len(ACCOUNTS)]
            if "id" in actor and series is not None:
                actor["id"] = f"batch-{batch}-sequence-{series}"
            if "ip" in actor:
                actor["ip"] = f"198.51.100.{1 + n % 23}" if series is None else f"203.0.113.{30 + 8 * batch + series % 10}"
        if device := neo.get("device"):
            if device["id"] == "vector-critical-device":
                device["name"] = "Domain controller"
            elif "name" in device:
                device["name"] = DEVICES[style % len(DEVICES)]
                device["id"] = str(123456780 + style % len(DEVICES))
            for obj in (neo, device):
                if "link" in obj and "devices?open=" in obj["link"]:
                    obj["link"] = f"https://{hostname}.example.com/devices?open={device['id']}"
        if audit := neo.get("audit"):
            # Isolate regular events from the sequence that reuses a number.
            audit["seq"] = 10000 + n if series != 907 else audit["seq"] + 10 * batch
        if series is not None and (session := neo.get("session")):
            session["from_ip"] = "192.0.2.14"
        rule_id = str(base + vector["offset"])
        return event, {"data": event, "rule": {
            "groups": vector["groups"], "id": rule_id, "level": vector["level"], "description": rules[rule_id],
        }}

    def varied(name, batch, count, vary=None):
        for i in range(count):
            event, expected = sample(by_type[f"event {name}"], batch)
            if vary:
                vary(event["neodesk"], i)
            yield event, expected

    for batch in range(BATCHES):
        rows = [sample(vector, batch) for vector in vectors[batch::BATCHES]]
        rows.extend(varied("session.started", batch, 6 + batch % 3, lambda neo, i: neo["session"].update(
            kind=("remote", "remote", "file", "terminal", "port_forward", "camera")[i % 6],
            transport=("punch_hole", "request_relay")[i % 2],
            unattended=("no", "yes", "no", "unknown")[i % 4],
            from_name=ACCOUNTS[i % len(ACCOUNTS)],
        )))
        rows.extend(varied("session.ended", batch, 3))
        rows.append(sample(by_type["audit_action unattended_caller_refused"], batch))
        rows.extend(varied("session.file_transfer", batch, 3 + batch % 2, lambda neo, i: neo["file"].update(
            direction=("upload", "download")[i % 2])))
        rows.extend(varied("session.refused", batch, 2 + batch % 3, lambda neo, i: neo["event"].update(
            reason=("initiator_feature_off", "initiator_login_required", "relay_unavailable", "initiator_role_denied")[i])))
        rows.extend(varied("session.alarm", batch, 2, lambda neo, i: neo["session"].update(
            alarm=("ip_not_allowed", "session_scope_violation")[i])))
        rows.extend(varied("fleet.task_started", batch, 5, lambda neo, i: neo["task"].update(
            kind=("script", "restart", "update", "install", "file_deploy")[i])))
        rows.extend(varied("fleet.run_finished", batch, 3 + batch % 2, lambda neo, i: neo["task"].update(
            status=("failed", "timed_out", "unsupported", "cancelled")[i], run_id=f"{batch + 1}{i:02}")))
        for name in ("address_blocked", "banned_device", "key_mismatch", "relay_refused", "new_device",
                     "device_token_refused", "join_request_waiting", "rate_limited"):
            rows.extend(varied("security." + name, batch, 1 + (batch + len(name)) % 3))
        for name in ("succeeded", "failed", "locked_out", "blocked", "second_factor_failed", "second_factor_required"):
            rows.extend(varied("signin." + name, batch, 1))
        # Put the single critical-device event at the end so a recent
        # correlation page includes a device as well as account and IP records.
        critical = next(seq for seq, steps in sequences.items() if "vector-critical-device" in steps[0]["event"])
        grouped = {seq: steps for seq, steps in sequences.items() if seq != critical}
        waves = [
            [sample(vector, batch, seq) for seq, vector in zip(grouped, wave) if vector is not None]
            for wave in itertools.zip_longest(*grouped.values())
        ]
        waves[-1].append(sample(sequences[critical][0], batch, critical))
        yield rows, waves


def lines_to_send(rows):
    for event, _ in rows:
        event["neodesk"]["event"]["time"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        yield json.dumps(event) + "\n"
