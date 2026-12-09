#!/usr/bin/env python3
"""Writes docs/api-renames-4.0.0.md: every API member 4.0.0 renamed to
snake_case, with its route.

It compares the API at BASE, the last commit of main before the rename,
with the working tree: the operations of neodesk-server/openapi/openapi.json
(request and answer properties at every depth, query parameters and path
placeholders) and the recorded requests and answers of the contract goldens
(console/contract/testdata/golden), which also hold the routes openapi.json
leaves out. A camelCase name a route had at BASE that it no longer has,
while it has the name's snake_case form, is a rename.

    scripts/api-renames.py           write the file
    scripts/api-renames.py --check   exit 1 when the file is not up to date

Run it from anywhere in the checkout. Names that disappeared from a route
without their snake_case form taking their place are printed on stderr:
read them, since the table can't name a rename it can't see.
"""

import json
import os
import re
import subprocess
import sys
from urllib.parse import parse_qs

BASE = "e52ee72bc170960298dbe88aa694beae22ac012e"
SPEC = "neodesk-server/openapi/openapi.json"
GOLDEN = "neodesk-server/console/contract/testdata/golden"
ROUTES = "neodesk-server/console/contract/testdata/routes.json"
OUT = "docs/api-renames-4.0.0.md"

CAMEL = re.compile(r"^[a-z][a-z0-9]*[A-Z]")
PLACEHOLDER = re.compile(r"\{([^}/]+)\}")
METHODS = {"get", "put", "post", "patch", "delete", "head", "options"}


def snake(name):
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def git(*args, data=None):
    return subprocess.run(["git", *args], input=data, capture_output=True, check=True).stdout


def shape(path):
    """A path template with its placeholders unnamed: the key that finds a
    route again after its placeholders were renamed."""
    return PLACEHOLDER.sub("{}", path)


class API:
    """The members of every route of one state of the checkout."""

    def __init__(self, spec, goldens, routes):
        self.spec = spec
        # route key (METHOD, shape) -> the template as written, its members
        self.templates = {}
        self.members = {}
        self.operations = set()
        self.patterns = []
        for path, item in spec.get("paths", {}).items():
            for method, op in item.items():
                if method not in METHODS:
                    continue
                key = (method.upper(), shape(path))
                self.templates[key] = path
                self.operations.add(key)
                names = set()
                self.walk(op, names, set())
                self.members.setdefault(key, set()).update(names)
                rx = "^" + PLACEHOLDER.sub("[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "/?$"
                # the console takes other spellings of a route (/API/Stats/)
                self.patterns.append((path.count("{"), method.upper(), re.compile(rx, re.IGNORECASE), key))
        # the console's routes openapi.json leaves out, from the contract
        # suite's route list (/api/nd/:id/top as /api/nd/{id}/top)
        for r in routes:
            if r.get("app") != "console" or r.get("method") in (None, "ALL"):
                continue
            path = re.sub(r":([A-Za-z_]+)", r"{\1}", r["path"])
            key = (r["method"], shape(path))
            if key in self.operations:
                continue
            self.templates[key] = path
            self.operations.add(key)
            self.members.setdefault(key, set())
            rx = "^" + PLACEHOLDER.sub("[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "/?$"
            self.patterns.append((path.count("{"), r["method"], re.compile(rx, re.IGNORECASE), key))
        # a path without placeholders before one with them
        self.patterns.sort(key=lambda p: p[0])
        for g in goldens:
            req = g.get("request") or {}
            method = (req.get("method") or "GET").upper()
            path = (req.get("path") or "").split("?")[0]
            if not path:
                continue
            key = self.route(method, path)
            names = self.members.setdefault(key, set())
            keys(req.get("body"), names)
            keys(req.get("query"), names)
            if "?" in (req.get("path") or ""):
                names.update(n.removesuffix("[]") for n in parse_qs(req["path"].split("?", 1)[1], keep_blank_values=True))
            for a in g.get("answers") or []:
                keys(((a.get("body") or {}).get("json")), names)

    def route(self, method, path):
        for _, m, rx, key in self.patterns:
            if m == method and rx.match(path):
                return key
        key = (method, shape(path))
        self.templates.setdefault(key, path)
        return key

    def resolve(self, ref):
        node = self.spec
        for part in ref.lstrip("#/").split("/"):
            node = (node or {}).get(part)
        return node

    def walk(self, v, out, seen):
        if isinstance(v, dict):
            ref = v.get("$ref")
            if isinstance(ref, str):
                if ref not in seen:
                    self.walk(self.resolve(ref), out, seen | {ref})
                return
            for name, p in (v.get("properties") or {}).items():
                out.add(name)
                self.walk(p, out, seen)
            if v.get("in") == "query" and isinstance(v.get("name"), str):
                out.add(v["name"])
            for k, e in v.items():
                if k != "properties":
                    self.walk(e, out, seen)
        elif isinstance(v, list):
            for e in v:
                self.walk(e, out, seen)


def keys(v, out):
    if isinstance(v, dict):
        for k, e in v.items():
            out.add(k)
            keys(e, out)
    elif isinstance(v, list):
        for e in v:
            keys(e, out)


def goldens_at(ref):
    """The goldens at a commit (ref) or in the working tree (None)."""
    out = []
    if ref is None:
        for root, _, files in os.walk(GOLDEN):
            for f in files:
                if f.endswith(".json"):
                    with open(os.path.join(root, f), encoding="utf-8") as fh:
                        out.append(fh.read())
    else:
        names = [n for n in git("ls-tree", "-r", "--name-only", ref, "--", GOLDEN).decode().splitlines() if n.endswith(".json")]
        batch = git("cat-file", "--batch", data="".join(f"{ref}:{n}\n" for n in names).encode())
        i = 0
        while i < len(batch):
            nl = batch.index(b"\n", i)
            size = int(batch[i:nl].split()[2])
            out.append(batch[nl + 1 : nl + 1 + size].decode())
            i = nl + 1 + size + 1
    parsed = []
    for text in out:
        try:
            parsed.append(json.loads(text))
        except ValueError:
            pass
    return parsed


def main():
    os.chdir(git("rev-parse", "--show-toplevel").decode().strip())
    before = API(json.loads(git("show", f"{BASE}:{SPEC}")), goldens_at(BASE), json.loads(git("show", f"{BASE}:{ROUTES}"))["routes"])
    with open(SPEC, encoding="utf-8") as fh, open(ROUTES, encoding="utf-8") as rh:
        after = API(json.load(fh), goldens_at(None), json.load(rh)["routes"])

    rows, lost = set(), set()
    for key, old in before.members.items():
        new = after.members.get(key)
        if new is None:
            continue
        route = f"{key[0]} {after.templates[key]}"
        for name in old - new:
            if not CAMEL.match(name):
                continue
            if snake(name) in new:
                rows.add((name, snake(name), route))
            else:
                lost.add((name, route))
    for key, template in before.templates.items():
        now = after.templates.get(key)
        if now is None or now == template:
            continue
        for a, b in zip(PLACEHOLDER.findall(template), PLACEHOLDER.findall(now)):
            if a != b and CAMEL.match(a) and b == snake(a):
                rows.add(("{" + a + "}", "{" + b + "}", f"{key[0]} {now}"))
    removed = sorted(f"{key[0]} {before.templates[key]}" for key in before.operations - after.operations)

    lines = [
        "# API members renamed in 4.0.0",
        "",
        "NeoDesk 4.0.0 names the members of its API in snake_case. The table lists",
        "every member that had a camelCase name before, with the route that",
        "takes or answers it. Members the RustDesk client protocol and SCIM fix",
        "keep their names.",
        "",
        "Generated by `scripts/api-renames.py` from openapi.json and the contract",
        "goldens; run it again after a change instead of editing this file.",
        "",
        "| Old name | New name | Route |",
        "|---|---|---|",
    ]
    for old, new, route in sorted(rows, key=lambda r: (r[2].split(" ", 1)[1], r[2], r[0])):
        lines.append(f"| `{old}` | `{new}` | `{route}` |")
    if removed:
        lines += ["", "## Removed routes", "", "These routes had no caller and are gone:", ""]
        lines += [f"- `{r}`" for r in removed]
    text = "\n".join(lines) + "\n"

    for name, route in sorted(lost, key=lambda x: (x[1], x[0])):
        print(f"gone without {snake(name)}: {name} ({route})", file=sys.stderr)

    if "--check" in sys.argv[1:]:
        try:
            with open(OUT, encoding="utf-8") as fh:
                current = fh.read()
        except FileNotFoundError:
            current = ""
        if current != text:
            print(f"{OUT} is not up to date: run scripts/api-renames.py", file=sys.stderr)
            sys.exit(1)
        return
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"{OUT}: {len(rows)} renamed members, {len(removed)} removed routes")


if __name__ == "__main__":
    main()
