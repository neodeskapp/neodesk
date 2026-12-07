"""JSON handling for the NeoDesk dashboard installer (Python standard library)."""

import json
import re
import sys
from pathlib import Path


def inventory(path):
    objects = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        try:
            obj = json.loads(line)
            kind, object_id = obj["type"], obj["id"]
            if kind not in {"dashboard", "visualization", "search"}:
                raise ValueError(f"unexpected saved object type {kind!r}")
            if not re.fullmatch(r"neodesk-[a-z][a-z0-9-]*", object_id):
                raise ValueError(f"unexpected saved object ID {object_id!r}")
            key = f"{kind}/{object_id}"
            if key in objects:
                raise ValueError(f"duplicate saved object {key}")
            objects[key] = obj
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(f"{path}:{number}: {error}") from error
    if not objects:
        raise ValueError(f"{path}: no saved objects")
    return objects


def retired_objects(path, current):
    ids = set()
    for key in Path(path).read_text(encoding="utf-8").splitlines():
        if not re.fullmatch(r"(?:dashboard|visualization|search)/neodesk-[a-z][a-z0-9-]*", key) or key in ids:
            raise ValueError(f"{path}: invalid or duplicate retired ID {key!r}")
        ids.add(key)
    return ids - current.keys()


def print_imported(objects, response):
    if response.get("success") is not True:
        raise ValueError(f"saved object import failed: {json.dumps(response)}")
    imported = {}
    for item in response.get("successResults", []):
        key = f"{item['type']}/{item['id']}"
        if item.get("destinationId", item["id"]) != item["id"] or key in imported:
            raise ValueError(f"import returned an unexpected ID for {key}")
        imported[key] = item
    if imported.keys() != objects.keys() or response.get("successCount") != len(objects):
        raise ValueError("the dashboard did not confirm every saved object in the file")
    for key, obj in objects.items():
        print(f"Imported or updated {key} ({obj['attributes']['title']})")


def pattern_update(pattern, fields_file, format_link):
    attributes = pattern["attributes"]
    if pattern["id"] != "wazuh-alerts-*" or attributes["title"] != "wazuh-alerts-*":
        raise ValueError("the alerts index pattern is not wazuh-alerts-*")
    changes = {}
    if fields_file:
        names = Path(fields_file).read_text(encoding="utf-8").splitlines()
        if not names or len(set(names)) != len(names) or any(
            not re.fullmatch(r"data\.neodesk(?:\.[a-z][a-z0-9_]*)+", name) for name in names
        ):
            raise ValueError(f"{fields_file}: invalid dashboard field list")
        fields = json.loads(attributes.get("fields") or "[]")
        existing = {field["name"] for field in fields}
        missing = [dict(name=name, type="string", esTypes=["keyword"], searchable=True,
                        aggregatable=True, readFromDocValues=True)
                   for name in names if name not in existing]
        if missing:
            changes["fields"] = json.dumps(fields + missing)
    if format_link:
        formats = json.loads(attributes.get("fieldFormatMap") or "{}")
        field = "data.neodesk.link"
        formatter = {
            "id": "url",
            "params": {"type": "link", "urlTemplate": "{{rawValue}}", "labelTemplate": "Open in NeoDesk"},
        }
        if formats.get(field) != formatter:
            formats[field] = formatter
            changes["fieldFormatMap"] = json.dumps(formats)
    # Keep a concurrent edit to the pattern from being overwritten.
    if changes:
        return {"version": pattern["version"], "attributes": changes}


def main():
    try:
        cmd, path, *args = sys.argv[1:]
        if cmd == "inventory":
            # Remove dashboards before their referenced panels.
            print(*sorted(inventory(path)), sep="\n")
        elif cmd == "retired":
            print(*sorted(retired_objects(args[0], inventory(path))), sep="\n")
        elif cmd == "imported":
            print_imported(inventory(path), json.loads(Path(args[0]).read_text(encoding="utf-8")))
        elif cmd == "pattern-update":
            update = pattern_update(json.loads(Path(path).read_text(encoding="utf-8")), args[0], args[1] == "true")
            if update:
                print(json.dumps(update))
        else:
            raise ValueError(f"unknown command {cmd!r}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"import.sh: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
