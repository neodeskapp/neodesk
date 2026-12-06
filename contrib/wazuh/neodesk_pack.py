"""Install, check and remove the NeoDesk content pack on a Wazuh 4.x manager.

Runs on the manager with Wazuh's own Python (standard library only);
install.sh starts it. As root:

    python3 neodesk_pack.py install   [--pack DIR] [--yes] [--no-reload] [--restart] [--force] [--wazuh-dir DIR]
    python3 neodesk_pack.py uninstall [--yes] [--no-reload] [--restart] [--wazuh-dir DIR]
    python3 neodesk_pack.py logtest   --vectors FILE [--base N] [--wazuh-dir DIR] [--quiet]
    python3 neodesk_pack.py reload    [--wazuh-dir DIR]

install copies the pack's regular files into a private folder, checks
them against the manifest there and installs from those copies. It
writes only the pack's two file names and only when the file there is the
pack's: listed with its hash in the record of the last install
(var/neodesk-pack/installed.json), or carrying the pack's marker line. A
file the last install wrote and someone edited since is replaced only with
--force, after a backup that stays in var/neodesk-pack. Then
wazuh-analysisd -t (warning 7617 on one of the pack's ids counts as a
failure), every vector through logtest, and a reload of analysisd (4.13
and later) or a restart of the manager (asked first unless --yes). Any
failure puts the previous files back. One run at a time: the run holds
var/neodesk-pack/lock.

logtest sends every vector through analysisd's logtest socket, the one
wazuh-logtest and the API's PUT /logtest use, with one session. A new
session reads the files on disk, so it checks a pack before analysisd
itself loads it. Each vector goes in as the JSON line (as a Wazuh agent
reads it from a file, or POST /events delivers it; Wazuh's JSON decoder)
and in an RFC 3164 frame of the program neodesk, as remoted hands it on
after taking off the <PRI> (the pack's decoder). It checks the decoder,
rule id (base plus offset), level, groups, compliance tags and MITRE ids.
A site's own rule that hangs on the expected rule (if_sid, directly or
through other site rules in etc/rules) counts as the expected rule and is
listed as an override.

reload asks analysisd to load rules and decoders again
(queue/sockets/analysis, command reload-ruleset), as the API's
PUT /manager/analysisd/reload does.

Exit status 0 on success, 1 when a check failed or something was refused,
2 when the run couldn't start.
"""

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

MARKER = "<!-- neodesk-content-pack: generated from NeoDesk's event catalogue -->"
MANIFEST_NAME = "neodesk-wazuh-content-pack"
MANIFEST = "manifest.json"
VECTORS = "neodesk_vectors.jsonl"
# The pack's files and the folders Wazuh reads them from; nothing else
# under etc/ is ever written or removed
TARGETS = {
    "0011-neodesk_decoders.xml": ("etc/decoders", "decoders"),
    "0011-neodesk_rules.xml": ("etc/rules", "rules"),
}
RULES = "0011-neodesk_rules.xml"
SIZE = 1000
CUSTOM_FIRST, CUSTOM_LAST = 100000, 120000
SYSLOG_HEADER = "Dec  5 10:15:00 desk-01 "
COMPLIANCE = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc")
MAX_PACK_FILE = 64 << 20


class Refused(Exception):
    """A check failed or something was refused; the message says what."""


def say(msg):
    print("install.sh: " + msg, flush=True)


def warn(msg):
    print("install.sh: " + msg, file=sys.stderr, flush=True)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


# ---------------------------------------------------------------- Wazuh

class Wazuh:
    """One Wazuh installation: its folder, binaries and sockets."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.analysisd = os.path.join(self.root, "bin", "wazuh-analysisd")
        self.control = os.path.join(self.root, "bin", "wazuh-control")
        self.logtest_socket = os.path.join(self.root, "queue", "sockets", "logtest")
        self.analysis_socket = os.path.join(self.root, "queue", "sockets", "analysis")
        self.state = os.path.join(self.root, "var", "neodesk-pack")

    def check_present(self):
        for p in (self.analysisd, self.control):
            if not os.access(p, os.X_OK):
                raise Refused("no Wazuh manager in %s (%s is missing); this runs on the manager" % (self.root, p))

    def version(self):
        try:
            out = subprocess.run([self.control, "info", "-v"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 universal_newlines=True, timeout=60).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            out = ""
        v = out.lstrip("v")
        if not re.match(r"^\d+\.\d+\.\d+", v):
            raise Refused("can't tell the Wazuh version (%s info -v said %r)" % (self.control, out))
        return v

    def cluster_worker(self):
        try:
            with open(os.path.join(self.root, "etc", "ossec.conf"), encoding="utf-8", errors="replace") as f:
                conf = f.read()
        except OSError:
            return False
        for block in re.findall(r"<cluster>(.*?)</cluster>", conf, re.S):
            if re.search(r"<disabled>\s*no\s*</disabled>", block) and re.search(r"<node_type>\s*worker\s*</node_type>", block):
                return True
        return False

    def test_config(self):
        """wazuh-analysisd -t: (ok, lines worth showing, ids named missing by 7617)."""
        try:
            p = subprocess.run([self.analysisd, "-t"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, timeout=300, cwd=self.root)
        except (OSError, subprocess.SubprocessError) as e:
            return False, ["wazuh-analysisd -t didn't run: %s" % e], {}
        lines = [l for l in p.stdout.splitlines() if "INFO:" not in l and l.strip()]
        missing = {}
        for l in lines:
            m = re.search(r"\(7617\): Signature ID '(\d+)' was not found.*rule '(\d+)'", l)
            if m:
                missing.setdefault(int(m.group(1)), []).append(int(m.group(2)))
        return p.returncode == 0, lines, missing

    def reload(self):
        """(ok, message) of a reload-ruleset request to analysisd."""
        try:
            answer = ask(self.analysis_socket, {"version": 1, "origin": {"module": "neodesk-pack"},
                                                "command": "reload-ruleset"}, data_only=False)
        except (SocketError, OSError, ValueError) as e:
            return False, "can't ask analysisd to reload: %s" % e
        data = answer.get("data") or []
        if isinstance(data, str):
            data = [data]
        if answer.get("error", 1) != 0:
            return False, "analysisd refused to reload: %s" % ("; ".join(data) or answer.get("message", "no reason given"))
        return True, "; ".join("warning: %s" % w for w in data)

    def restart(self):
        """Restart this installation's manager: its systemd unit when the
        unit runs this folder's wazuh-control, else wazuh-control."""
        if shutil.which("systemctl"):
            try:
                execstart = subprocess.run(["systemctl", "show", "wazuh-manager", "-p", "ExecStart", "--value"],
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                           universal_newlines=True, timeout=30).stdout
                active = subprocess.run(["systemctl", "is-active", "--quiet", "wazuh-manager"], timeout=30).returncode == 0
            except (OSError, subprocess.SubprocessError):
                execstart, active = "", False
            if active and re.search(r"(^|[\s=;])" + re.escape(self.control) + r"(\s|;|$)", execstart):
                return subprocess.run(["systemctl", "restart", "wazuh-manager"], timeout=600).returncode == 0
        return subprocess.run([self.control, "restart"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=600).returncode == 0


# ---------------------------------------------------------------- sockets

class SocketError(Exception):
    pass


def ask(path, request, data_only=True):
    """One request on a socket of analysisd: a 4-byte little-endian length,
    then the JSON, both ways."""
    data = json.dumps(request).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(60)
        s.connect(path)
        s.sendall(struct.pack("<I", len(data)) + data)
        head = recv_exactly(s, 4)
        body = recv_exactly(s, struct.unpack("<I", head)[0])
    answer = json.loads(body.decode())
    if not data_only:
        return answer
    if answer.get("error", 0) != 0:
        raise SocketError("error %s: %s" % (answer.get("error"), answer.get("message")))
    return answer["data"]


def recv_exactly(s, n):
    out = b""
    while len(out) < n:
        chunk = s.recv(min(65536, n - len(out)))
        if not chunk:
            raise SocketError("the socket closed the connection")
        out += chunk
    return out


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
            except (SocketError, OSError, ValueError):
                pass


# ---------------------------------------------------------------- logtest

def site_parents(rules_dir, skip):
    """if_sid parents of every rule in the site's rule files: {id: [parent ids]}."""
    parents = {}
    try:
        names = sorted(os.listdir(rules_dir))
    except OSError:
        return parents
    for name in names:
        if not name.endswith(".xml") or name in skip:
            continue
        try:
            with open(os.path.join(rules_dir, name), encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        for m in re.finditer(r"<rule\b([^>]*)>(.*?)</rule>", text, re.S):
            rid = re.search(r"\bid\s*=\s*[\"'](\d+)[\"']", m.group(1))
            if not rid:
                continue
            ids = []
            for sid in re.findall(r"<if_sid>([^<]*)</if_sid>", m.group(2)):
                ids += [int(x) for x in re.split(r"[\s,]+", sid.strip()) if x.isdigit()]
            parents[int(rid.group(1))] = ids
    return parents


def hangs_on(rule_id, expected, parents, base):
    """Whether a site rule hangs on the expected rule through site rules."""
    seen, todo = set(), [rule_id]
    while todo:
        r = todo.pop()
        if r in seen or base <= r < base + SIZE:
            continue
        seen.add(r)
        for p in parents.get(r, []):
            if p == expected:
                return True
            todo.append(p)
    return False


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
    dec = "any decoder" if v.get("any_decoder") else "decoder %s" % decoder
    if v["offset"] < 0:
        return "no rule from %d to %d, %s" % (base, base + SIZE - 1, dec)
    parts = ["rule %d level %d groups %s" % (base + v["offset"], v["level"], v["groups"])]
    for key in COMPLIANCE:
        if v.get(key):
            parts.append("%s %s" % (key, v[key]))
    if v.get("mitre"):
        parts.append("mitre %s" % v["mitre"])
    parts.append(dec)
    return ", ".join(parts)


def check_answer(v, out, base, decoder, parents):
    """(problem or None, override rule id or None) for Wazuh's answer."""
    rule = out.get("rule")
    got_decoder = out.get("decoder", {}).get("name")
    if not v.get("any_decoder") and got_decoder != decoder:
        return "want %s; Wazuh answered %s" % (expected(v, base, decoder), describe(rule, got_decoder)), None
    if v["offset"] < 0:
        if rule and base <= int(rule.get("id", 0)) < base + SIZE:
            return "want %s; Wazuh answered %s" % (expected(v, base, decoder), describe(rule, got_decoder)), None
        return None, None
    want = base + v["offset"]
    if rule:
        rid = int(rule.get("id", 0))
        if rid != want and not (base <= rid < base + SIZE) and hangs_on(rid, want, parents, base):
            return None, rid
        if (rid == want
                and int(rule.get("level", -1)) == v["level"]
                and list(rule.get("groups", [])) == v["groups"]
                and all(list(rule.get(k, [])) == v.get(k, []) for k in COMPLIANCE)
                and list(rule.get("mitre", {}).get("id", [])) == v.get("mitre", [])):
            return None, None
    return "want %s; Wazuh answered %s" % (expected(v, base, decoder), describe(rule, got_decoder)), None


def run_logtest(socket_path, vectors_path, base, modes, quiet, max_failures, rules_dir):
    """Send every vector; return the number of failed checks."""
    with open(vectors_path, encoding="utf-8") as f:
        vectors = [json.loads(line) for line in f if line.strip()]
    if not vectors:
        raise Refused("no vectors in %s" % vectors_path)
    parents = site_parents(rules_dir, set(TARGETS)) if rules_dir else {}
    session = Session(socket_path)
    failed, total, overrides = 0, 0, []
    start = time.monotonic()
    try:
        for m in modes:
            failed_here = 0
            for v in vectors:
                if v.get("modes") and m not in v["modes"]:
                    continue
                total += 1
                if m == "json":
                    out = session.process(v["event"], "json", "/var/lib/neodesk/wazuh/neodesk.json")
                    decoder = "json"
                else:
                    line = SYSLOG_HEADER + (v.get("program") or "neodesk") + ": " + v["event"]
                    out = session.process(line, "syslog", "198.51.100.10")
                    decoder = "neodesk"
                problem, override = check_answer(v, out, base, decoder, parents)
                if override:
                    overrides.append((m, v["name"], override, base + v["offset"]))
                if problem:
                    failed_here += 1
                    if failed_here <= max_failures:
                        print("FAIL [%s] %s: %s" % (m, v["name"], problem))
                elif not quiet:
                    print("ok   [%s] %s" % (m, v["name"]))
            if failed_here > max_failures:
                print("FAIL [%s] and %d more" % (m, failed_here - max_failures))
            failed += failed_here
    except (SocketError, OSError, ValueError) as e:
        raise Refused("logtest couldn't be asked: %s" % e)
    finally:
        session.close()
    for m, name, rid, want in overrides:
        print("override [%s] %s: your rule %d hangs on %d and answered instead" % (m, name, rid, want))
    print("logtest: %d of %d checks passed (%d vectors, %d overridden by your rules) in %.1fs"
          % (total - failed, total, len(vectors), len(overrides), time.monotonic() - start), flush=True)
    return failed


# ---------------------------------------------------------------- files

def read_regular(path_or_name, dir_fd=None, limit=MAX_PACK_FILE):
    """Read a regular file without following a symlink; None when missing."""
    try:
        fd = os.open(path_or_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None
        if e.errno == errno.ELOOP:
            raise Refused("%s is a symbolic link; not touching it" % path_or_name)
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("%s is not a regular file; not touching it" % path_or_name)
        if st.st_size > limit:
            raise Refused("%s is larger than %d bytes" % (path_or_name, limit))
        chunks = []
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def open_dir(path):
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise Refused("can't open the folder %s: %s" % (path, e.strerror))


def write_atomic(dir_fd, name, data, mode, uid, gid):
    """Write through a temporary name in the same folder, with owner and
    mode set before it replaces the file."""
    tmp = ".%s.neodesk-%d-%s" % (name, os.getpid(), os.urandom(4).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.fsync(dir_fd)


def remove(dir_fd, name):
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    os.fsync(dir_fd)


class Target:
    """One of the pack's files on the manager, as it was before the run."""

    def __init__(self, wazuh, name):
        self.name = name
        self.folder = os.path.join(wazuh.root, TARGETS[name][0])
        self.path = os.path.join(self.folder, name)
        self.dir_fd = open_dir(self.folder)
        got = read_regular(name, dir_fd=self.dir_fd)
        self.old = got[0] if got else None
        self.old_st = got[1] if got else None

    def owner(self):
        """Owner and group Wazuh gives its custom files: those of
        local_rules.xml or local_decoder.xml, else root and the folder's group."""
        for local in ("local_rules.xml", "local_decoder.xml"):
            try:
                st = os.stat(local, dir_fd=self.dir_fd, follow_symlinks=False)
                if stat.S_ISREG(st.st_mode):
                    return st.st_uid, st.st_gid
            except OSError:
                pass
        st = os.fstat(self.dir_fd)
        return 0, st.st_gid

    def put_back(self):
        if self.old is None:
            remove(self.dir_fd, self.name)
        else:
            write_atomic(self.dir_fd, self.name, self.old, stat.S_IMODE(self.old_st.st_mode),
                         self.old_st.st_uid, self.old_st.st_gid)


def classify(t, record, force):
    """Whose the file at a pack name is: None (absent), 'ours', 'edited'
    (ours, changed since; allowed with --force) or a refusal."""
    if t.old is None:
        return None
    rec = record.get("files", {}).get(t.name)
    h = sha256(t.old)
    first = t.old.split(b"\n", 1)[0].decode("utf-8", "replace")
    if rec == h:
        return "ours"
    if rec is not None:
        if force:
            return "edited"
        raise Refused("%s was changed since the pack installed it (its hash differs from the record); "
                      "--force replaces it and keeps a backup" % t.path)
    if first == MARKER:
        return "ours"
    raise Refused("%s is not the pack's: it has neither the pack's marker line nor an entry in %s; "
                  "rename it, then run this again" % (t.path, os.path.join("var", "neodesk-pack", "installed.json")))


# ---------------------------------------------------------------- the pack

def load_pack(pack_dir, private):
    """Copy the pack's files into a private folder, check the copies
    against the manifest copy, and return (manifest, folder of copies)."""
    try:
        dfd = os.open(pack_dir, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise Refused("no pack folder %s: %s" % (pack_dir, e.strerror))
    try:
        copies = {}
        for name in [MANIFEST, VECTORS] + sorted(TARGETS):
            got = read_regular(name, dir_fd=dfd)
            if got is None:
                raise Refused("%s is missing from the pack in %s" % (name, pack_dir))
            copies[name] = got[0]
    finally:
        os.close(dfd)
    for name, data in copies.items():
        with open(os.open(os.path.join(private, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
            f.write(data)
    try:
        m = json.loads(copies[MANIFEST].decode("utf-8"))
    except ValueError as e:
        raise Refused("the pack's manifest is no JSON: %s" % e)
    if not isinstance(m, dict) or m.get("name") != MANIFEST_NAME:
        raise Refused("%s is not the manifest of NeoDesk's content pack" % os.path.join(pack_dir, MANIFEST))
    base, version = m.get("base"), m.get("version")
    if type(base) is not int or not CUSTOM_FIRST <= base <= CUSTOM_LAST - SIZE + 1:
        raise Refused("the manifest's base %r is not a number from %d to %d" % (base, CUSTOM_FIRST, CUSTOM_LAST - SIZE + 1))
    if type(version) is not int or version < 1:
        raise Refused("the manifest's version %r is not a positive number" % (version,))
    wz = m.get("wazuh") or {}
    for key in ("min", "below"):
        if not isinstance(wz.get(key), str) or not re.match(r"^\d+\.\d+\.\d+$", wz[key]):
            raise Refused("the manifest's wazuh.%s %r is not a version" % (key, wz.get(key)))
    files = m.get("files")
    want = {VECTORS} | set(TARGETS)
    if not isinstance(files, list) or sorted(f.get("name") for f in files if isinstance(f, dict)) != sorted(want) \
            or len(files) != len(want):
        raise Refused("the manifest must list exactly %s" % ", ".join(sorted(want)))
    for f in files:
        h = f.get("sha256")
        if not isinstance(h, str) or sha256(copies[f["name"]]) != h:
            raise Refused("%s doesn't match the manifest's hash: export the pack again" % f["name"])
    for name in TARGETS:
        if copies[name].split(b"\n", 1)[0].decode("utf-8", "replace") != MARKER:
            raise Refused("%s in the pack lacks the pack's marker line" % name)
    return m


# ---------------------------------------------------------------- state

class State:
    """var/neodesk-pack: the lock, the record of the last install, kept backups."""

    def __init__(self, wazuh):
        self.dir = wazuh.state
        self.lock_fd = None

    def lock(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        st = os.lstat(self.dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
            raise Refused("%s is not a folder owned by root" % self.dir)
        os.chmod(self.dir, 0o700)
        self.lock_fd = os.open(os.path.join(self.dir, "lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused("another run of install.sh holds %s; wait for it" % os.path.join(self.dir, "lock"))

    def record(self):
        got = read_regular(os.path.join(self.dir, "installed.json"))
        if not got:
            return {}
        try:
            r = json.loads(got[0].decode("utf-8"))
            return r if isinstance(r, dict) else {}
        except ValueError:
            return {}

    def save(self, record):
        dfd = open_dir(self.dir)
        try:
            if record is None:
                remove(dfd, "installed.json")
            else:
                write_atomic(dfd, "installed.json", (json.dumps(record, indent=2, sort_keys=True) + "\n").encode(),
                             0o600, 0, 0)
        finally:
            os.close(dfd)

    def backup(self, name, data):
        folder = os.path.join(self.dir, "backup-" + time.strftime("%Y%m%dT%H%M%S"))
        os.makedirs(folder, mode=0o700, exist_ok=True)
        path = os.path.join(folder, name)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as f:
            f.write(data)
        return path


# ---------------------------------------------------------------- install

def confirm_restart(args, version):
    if args.yes:
        return True
    if not sys.stdin.isatty():
        say("this needs a restart of the Wazuh manager (Wazuh %s, or --restart). The files are installed and checked;" % version)
        say("restart the manager when it suits you, or run this again with --yes")
        return False
    sys.stdout.write("This needs a restart of the Wazuh manager (Wazuh %s). Restart it now? [y/N] " % version)
    sys.stdout.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def apply_and_load(args, wazuh, version, targets, changes, record_after, state):
    """Write the changes, check, load; put everything back on failure."""
    changed = False

    def put_back(reason):
        warn(reason)
        if not changed:
            return
        warn("putting the previous files back")
        for t in targets:
            t.put_back()
        ok, lines, _ = wazuh.test_config()
        if ok:
            warn("the previous files are back and wazuh-analysisd -t passes")
        else:
            warn("the previous files are back, but wazuh-analysisd -t still fails:")
            for l in lines:
                warn("  " + l)

    try:
        for t, data in changes:
            changed = True
            if data is None:
                remove(t.dir_fd, t.name)
            else:
                uid, gid = t.owner()
                write_atomic(t.dir_fd, t.name, data, 0o660, uid, gid)
        ok, lines, missing = wazuh.test_config()
        ours = args.ids
        dropped = {sid: rules for sid, rules in missing.items() if sid in ours}
        for l in lines:
            print("  " + l, flush=True)
        if not ok:
            put_back("wazuh-analysisd -t fails")
            return False
        if dropped:
            for sid, rules in sorted(dropped.items()):
                warn("rule(s) %s hang on rule %d, which %s" % (", ".join(map(str, rules)), sid,
                     "the pack no longer has" if not args.uninstall else "goes with the pack"))
            put_back("Wazuh would drop those rules (warning 7617)%s" %
                     ("; remove or change them first" if args.uninstall else ""))
            return False
        if not args.uninstall:
            say("sending the pack's vectors through logtest")
            failed = run_logtest(wazuh.logtest_socket, args.vectors_path, args.base, ["json", "syslog"], True, 40,
                                 os.path.join(wazuh.root, "etc", "rules"))
            if failed:
                put_back("logtest doesn't raise the rules the pack expects")
                return False
    except BaseException as e:
        put_back("stopped: %s" % (e if str(e) else type(e).__name__))
        raise

    if args.no_reload:
        state.save(record_after)
        say("done; the manager reads the files at its next reload or restart")
        return True
    if not args.restart and version_tuple(version) >= (4, 13, 0):
        ok, msg = wazuh.reload()
        if ok:
            state.save(record_after)
            say("analysisd reloaded the rules and decoders" + ("; " + msg if msg else ""))
            return True
        warn(msg)
        for t in targets:
            t.put_back()
        ok2, msg2 = wazuh.reload()
        if ok2:
            warn("the previous files are back and analysisd loaded them")
        else:
            warn("the previous files are back, but analysisd refused them too: %s" % msg2)
        return False
    if not confirm_restart(args, version):
        state.save(record_after)
        return True
    say("restarting the Wazuh manager")
    if wazuh.restart():
        state.save(record_after)
        return True
    warn("the manager didn't restart with the new files; putting the previous files back")
    for t in targets:
        t.put_back()
    if wazuh.restart():
        warn("the previous files are back and the manager restarted with them")
    else:
        warn("the previous files are back, but the manager didn't restart either: look at %s/logs/ossec.log" % wazuh.root)
    return False


def install(args):
    wazuh = Wazuh(args.wazuh_dir)
    wazuh.check_present()
    if os.geteuid() != 0:
        raise Refused("run it as root: it writes to %s/etc" % wazuh.root)
    version = wazuh.version()
    if wazuh.cluster_worker():
        raise Refused("this manager is a cluster worker: install the pack on the master, which copies the files to the workers")
    state = State(wazuh)
    state.lock()
    record = state.record()
    private = tempfile.mkdtemp(prefix="neodesk-pack-")
    try:
        os.chmod(private, 0o700)
        if args.uninstall:
            args.ids = set()
            targets = [Target(wazuh, n) for n in sorted(TARGETS)]
            present = []
            for t in targets:
                kind = classify(t, record, args.force)
                if kind == "edited":
                    say("%s was changed since the pack installed it; kept a copy in %s" % (t.path, state.backup(t.name, t.old)))
                if kind:
                    present.append(t)
            if not present:
                say("the pack is not installed; nothing to remove")
                return 0
            for t in present:
                args.ids |= set(int(x) for x in re.findall(rb'<rule id="(\d+)"', t.old)) if t.name == RULES else set()
            ok, lines, _ = wazuh.test_config()
            if not ok:
                raise Refused("wazuh-analysisd -t fails before anything was changed; fix that first:\n  " + "\n  ".join(lines))
            say("removing %s" % ", ".join(t.path for t in present))
            done = apply_and_load(args, wazuh, version, present, [(t, None) for t in present], None, state)
            if done:
                say("done; the pack is removed")
            return 0 if done else 1

        m = load_pack(os.path.abspath(args.pack), private)
        if version_tuple(version) < version_tuple(m["wazuh"]["min"]):
            raise Refused("Wazuh %s is older than the pack needs (%s)" % (version, m["wazuh"]["min"]))
        if version_tuple(version) >= version_tuple(m["wazuh"]["below"]):
            raise Refused("Wazuh %s is not 4.x; this pack is for 4.x" % version)
        args.base = m["base"]
        args.ids = set(range(args.base, args.base + SIZE))
        args.vectors_path = os.path.join(private, VECTORS)
        targets = [Target(wazuh, n) for n in sorted(TARGETS)]
        for t in targets:
            if classify(t, record, args.force) == "edited":
                kept = state.backup(t.name, t.old)
                say("%s was changed since the pack installed it; kept a copy in %s" % (t.path, kept))
        ok, lines, _ = wazuh.test_config()
        if not ok:
            raise Refused("wazuh-analysisd -t fails before anything was changed; fix that first:\n  " + "\n  ".join(lines))
        changes = []
        new_record = {"version": m["version"], "base": args.base, "sha256": m.get("sha256"), "files": {},
                      "installed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        for t in targets:
            with open(os.path.join(private, t.name), "rb") as f:
                data = f.read()
            new_record["files"][t.name] = sha256(data)
            changes.append((t, data))
        say("installing pack version %d (rule ids %d to %d)" % (m["version"], args.base, args.base + SIZE - 1))
        done = apply_and_load(args, wazuh, version, targets, changes, new_record, state)
        if done:
            say("done; pack version %d is installed" % m["version"])
        return 0 if done else 1
    finally:
        shutil.rmtree(private, ignore_errors=True)


# ---------------------------------------------------------------- main

def interrupted(signum, frame):
    raise KeyboardInterrupt()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command")
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("install", "uninstall"):
        s = sub.add_parser(name)
        s.add_argument("--wazuh-dir", default="/var/ossec")
        s.add_argument("--yes", "-y", action="store_true", help="restart without asking where a restart is needed")
        s.add_argument("--no-reload", action="store_true", help="leave the reload or restart to you")
        s.add_argument("--restart", action="store_true", help="restart even where a reload would do")
        s.add_argument("--force", action="store_true", help="replace a pack file that was changed since it was installed")
        if name == "install":
            s.add_argument("--pack", default=os.path.join(here, "pack"))
    lt = sub.add_parser("logtest")
    lt.add_argument("--vectors", required=True)
    lt.add_argument("--base", type=int, default=117000)
    lt.add_argument("--wazuh-dir", default="/var/ossec")
    lt.add_argument("--modes", default="json,syslog")
    lt.add_argument("--quiet", action="store_true")
    lt.add_argument("--max-failures", type=int, default=40)
    rl = sub.add_parser("reload")
    rl.add_argument("--wazuh-dir", default="/var/ossec")
    args = p.parse_args()
    if not args.command:
        p.print_help()
        return 2
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command in ("install", "uninstall"):
            args.uninstall = args.command == "uninstall"
            return install(args)
        wazuh = Wazuh(args.wazuh_dir)
        if args.command == "reload":
            ok, msg = wazuh.reload()
            print(("analysisd reloaded the rules and decoders" + ("; " + msg if msg else "")) if ok else msg)
            return 0 if ok else 1
        modes = [m.strip() for m in args.modes.split(",") if m.strip()]
        if not modes or any(m not in ("json", "syslog") for m in modes):
            raise Refused("--modes takes json, syslog or both")
        failed = run_logtest(wazuh.logtest_socket, args.vectors, args.base, modes, args.quiet, args.max_failures,
                             os.path.join(wazuh.root, "etc", "rules"))
        return 1 if failed else 0
    except Refused as e:
        warn(str(e))
        return 1
    except KeyboardInterrupt:
        warn("stopped")
        return 130


if __name__ == "__main__":
    sys.exit(main())
