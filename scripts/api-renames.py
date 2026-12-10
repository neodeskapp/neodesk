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

# Answers the comparison can't see: at BASE openapi.json described other
# members than these routes sent (module status) or left the route out (the
# bundle's download page), and no golden recorded the members. Each old name
# is what the route's code sent at BASE; the new name must be in the route's
# description in the working tree.
HAND = {
    ("GET", "/api/generator/module/status"): [
        "binariesPresent", "buildCapabilities", "buildReadiness", "buildReady", "buildsPossible",
        "installedCommit", "packageFormats", "providerConfigured", "remoteCommit",
        "signingKeyGenerated", "signingPublicKey", "signingSeedPath", "signingSeedPresent",
        "sourceDir", "sourceReady", "syncStartedAt", "syncedAt", "templatesPresent",
        "termsAccepted", "updateAvailable", "updateError",
    ],
    ("GET", "/api/d/{publicId}/page"): ["companyName", "defaultLang", "publicId", "shortText", "showPoweredBy"],
}

# Members openapi.json described at BASE that the route never sent, so
# their disappearance is no rename
NEVER_SENT = {
    ("GET", "/api/generator/module/status"): {
        "clientRepo", "installedAt", "installedVersion", "manifestError", "manifestValid",
        "manifestVersion", "moduleDir", "templateCount", "templatesDir",
    },
}

# Request members the route read only under the new name already at BASE:
# openapi.json or a contract case named them in camelCase, so a request
# with the old name never worked and isn't refused now
NEVER_READ = {
    ("POST", "/api/files/transfer"): {"deviceId", "mimeType"},
    ("GET", "/api/files/transfers"): {"deviceId"},
    ("POST", "/api/generator/preview"): {"textMutedColor"},
    ("POST", "/api/nd/file-transfer"): {"deviceId", "transferId"},
}

# The branding members of a client bundle that the contract cases don't
# send; "old:new" where the new name is no plain snake_case
BUNDLE_BRANDING = ["apiServer", "apiPort", "disableSettings", "shortText", "contactEmail", "contactPhone", "logoDataUrl",
        "accentColor", "allowUnattended", "installService", "autoStart:autostart", "defaultLang", "useHttps",
        "productLabel", "hideProductType"]

# Request members the comparison can't see: no golden sent them and
# openapi.json doesn't describe the body (the second factor's recovery
# code), branding settings no case sets, a bundle's branding, and the settings of a CDAP Studio
# flow's nodes, which travel inside flow_json as text. The route takes the
# new name and refuses the old one (neodesk-server/renamed).
HAND_REQUESTS = {
    ("POST", "/api/auth/totp/verify"): ["recoveryCode"],
    ("POST", "/api/settings/branding"): ["agentBgOverlay", "agentBgSize", "loginBgSize"],
    ("POST", "/api/cdap-studio/flows"): [
        "authToken", "bodyTemplate", "bufferSize", "commandType", "dataType", "fieldMapping", "jmesPath",
        "payloadTemplate", "serialPort", "slaveId", "unitId", "valueField", "widgetId",
    ],
    ("POST", "/api/generator/bundles"): BUNDLE_BRANDING,
    ("POST", "/api/generator/preview"): BUNDLE_BRANDING,
    ("PUT", "/api/generator/bundles/{bundle_id}"): BUNDLE_BRANDING,
    ("PUT", "/api/cdap-studio/flows/{id}"): [
        "authToken", "bodyTemplate", "bufferSize", "commandType", "dataType", "fieldMapping", "jmesPath",
        "payloadTemplate", "serialPort", "slaveId", "unitId", "valueField", "widgetId",
    ],
}

# Answer members the comparison can't see: no golden recorded them at
# BASE and openapi.json didn't describe them. The sign-in steps of an
# account with a second factor or a password to change, the second
# factor's set-up, the impersonation block of the bootstrap, the boot
# script, which is JavaScript, not JSON, and members only a real update or
# capacity test fills.
HAND_ANSWERS = {
    ("POST", "/api/auth/login"): ["totpRequired", "passwordChangeRequired", "passkeySetupRequired", "totpSetupRequired"],
    ("POST", "/api/auth/totp/verify"): ["passwordChangeRequired", "passkeySetupRequired", "totpSetupRequired"],
    ("POST", "/api/auth/totp/setup"): ["qrCode", "otpauthUrl"],
    ("POST", "/api/auth/totp/required/setup"): ["qrCode", "otpauthUrl"],
    ("POST", "/api/auth/totp/enable"): ["recoveryCodes"],
    ("POST", "/api/auth/totp/required/enable"): ["recoveryCodes"],
    ("POST", "/api/auth/totp/recovery-codes"): ["recoveryCodes"],
    ("GET", "/api/auth/login-page"): ["rememberMeOff"],
    ("GET", "/api/console/bootstrap"): ["roleLabel", "adminUsername", "adminDisplayName", "canExtend"],
    ("GET", "/console-boot.js"): ["brandingRevision", "poweredBy", "publicPaths"],
    # an update's checks and outcome, which the test servers never reach
    ("GET", "/api/settings/updates/preflight"): [
        "availableBytes", "minimumFreeBytes", "binPath", "versionNumber", "meetsMinimum", "needsUpgrade",
    ],
    ("GET", "/api/settings/updates/backups"): ["binarySha256", "dataBackup", "minRollbackVersion"],
    ("GET", "/api/settings/updates/last-result"): ["savedAt", "rolledBack", "consoleRestartNote"],
    ("GET", "/api/settings/updates/changes"): ["localPath", "previousPath"],
    ("POST", "/api/settings/updates/install"): ["targetPath"],
    # the capacity test's measurements, which no test run finishes
    ("GET", "/api/server-attestation/result"): ["goStats", "memTotalBytes", "signalPort"],
    ("GET", "/api/server-attestation/status"): ["goStats", "memTotalBytes", "signalPort"],
}

# Members renamed to a name that is more than their snake_case form: the
# formats standard wants an instant to end in _at
RENAMED = {
    ("GET", "/api/settings/updates/check"): {"latestDate": "latest_committed_at"},
    ("POST", "/api/settings/restore"): {"backupDate": "backed_up_at"},
}

# Request members the route never read, which the console stopped sending
DROPPED = {
    ("GET", "/api/settings/updates/preflight"): {"serverUpdate"},
}

# Members a contract case sends to show that the route ignores or refuses
# a name it doesn't know: no route takes them, under either name
UNKNOWN = {
    ("PUT", "/api/accessibility"): {"fontScale"},
    ("POST", "/api/settings/branding"): {"notASetting"},
    ("GET", "/api/cdap-studio/flows"): {"createdBy"},
}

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
        # route key -> the members a request sends (body, query), apart
        # from those of the answers
        self.requests = {}
        self.operations = set()
        self.patterns = []
        for path, item in spec.get("paths", {}).items():
            for method, op in item.items():
                if method not in METHODS:
                    continue
                key = (method.upper(), shape(path))
                self.templates[key] = path
                self.operations.add(key)
                names, sent = set(), set()
                self.walk(op, names, set())
                self.walk({k: op.get(k) for k in ("parameters", "requestBody")}, sent, set())
                self.members.setdefault(key, set()).update(names)
                self.requests.setdefault(key, set()).update(sent)
                rx = "^" + PLACEHOLDER.sub("[^/]+", re.escape(path).replace(r"\{", "{").replace(r"\}", "}")) + "/?$"
                # the console takes other spellings of a route (/API/Stats/)
                self.patterns.append((path.count("{"), method.upper(), re.compile(rx, re.IGNORECASE), key))
        # the console's routes openapi.json leaves out, from the contract
        # suite's route list (/api/nd/:id/top as /api/nd/{id}/top)
        for r in routes:
            if r.get("app") != "console" or r.get("method") in (None, "ALL"):
                continue
            # /api/nd/commands/:id(\d+) as /api/nd/commands/{id}
            path = re.sub(r":([A-Za-z_]+)(\([^)]*\))?", r"{\1}", r["path"])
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
            sent = set()
            keys(req.get("body"), sent)
            keys(req.get("query"), sent)
            if "?" in (req.get("path") or ""):
                sent.update(n.removesuffix("[]") for n in parse_qs(req["path"].split("?", 1)[1], keep_blank_values=True))
            names.update(sent)
            self.requests.setdefault(key, set()).update(sent)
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
            # a bracket form a contract case sends (orgId[name]) is no member
            if not CAMEL.match(name) or "[" in name:
                continue
            if name in UNKNOWN.get((key[0], after.templates[key]), set()):
                continue
            if snake(name) in new:
                request = snake(name) in after.requests.get(key, set()) or name in before.requests.get(key, set())
                request = request and name not in NEVER_READ.get((key[0], after.templates[key]), set())
                answer = snake(name) in new - after.requests.get(key, set()) or name in old - before.requests.get(key, set())
                if request or answer:
                    rows.add((name, snake(name), route, " and ".join(w for w, on in (("request", request), ("answer", answer)) if on)))
            elif name in RENAMED.get((key[0], after.templates[key]), {}):
                new_name = RENAMED[(key[0], after.templates[key])][name]
                if new_name not in new:
                    sys.exit(f"RENAMED: {route} does not have {new_name}")
                request = name in before.requests.get(key, set())
                rows.add((name, new_name, route, "request" if request else "answer"))
            elif name not in NEVER_SENT.get((key[0], before.templates[key]), set()) and name not in DROPPED.get((key[0], after.templates[key]), set()):
                lost.add((name, route))
    for (method, path), names in HAND.items():
        key = (method, shape(path))
        for name in names:
            if snake(name) not in after.members.get(key, set()):
                sys.exit(f"HAND: {method} {path} does not describe {snake(name)}")
            if not any(r[0] == name and r[2] == f"{method} {after.templates[key]}" for r in rows):
                rows.add((name, snake(name), f"{method} {after.templates[key]}", "answer"))
    for (method, path), names in HAND_ANSWERS.items():
        for name in names:
            if not any(r[0] == name and r[2] == f"{method} {path}" for r in rows):
                rows.add((name, snake(name), f"{method} {path}", "answer"))
    for (method, path), names in HAND_REQUESTS.items():
        for name in names:
            old, _, new = name.partition(":")
            rows.add((old, new or snake(old), f"{method} {path}", "request"))
    for key, template in before.templates.items():
        now = after.templates.get(key)
        if now is None or now == template:
            continue
        for a, b in zip(PLACEHOLDER.findall(template), PLACEHOLDER.findall(now)):
            if a != b and CAMEL.match(a) and b == snake(a):
                rows.add(("{" + a + "}", "{" + b + "}", f"{key[0]} {now}", "path"))
    removed = sorted(f"{key[0]} {before.templates[key]}" for key in before.operations - after.operations)

    lines = [
        "# API members renamed in 4.0.0",
        "",
        "NeoDesk 4.0.0 names the members of its API in snake_case. The table lists",
        "every member that had a camelCase name before, with the route that",
        "takes or answers it. Members the RustDesk client protocol and SCIM fix",
        "keep their names.",
        "",
        "Sent in says where the member goes: a request that sends a member under",
        "its old name gets 400 with the new name, an answer only has the new one.",
        "",
        "Generated by `scripts/api-renames.py` from openapi.json and the contract",
        "goldens; run it again after a change instead of editing this file.",
        "",
        "| Old name | New name | Route | Sent in |",
        "|---|---|---|---|",
    ]
    for old, new, route, where in sorted(rows, key=lambda r: (r[2].split(" ", 1)[1], r[2], r[0])):
        lines.append(f"| `{old}` | `{new}` | `{route}` | {where} |")
    if removed:
        lines += ["", "## Removed routes", "", "These routes are gone:", ""]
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
