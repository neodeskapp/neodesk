"""Install, check and remove the NeoDesk content pack on a Wazuh 4.x manager.

Runs on the manager with Wazuh's own Python (standard library only);
install.sh starts it. As root:

    python3 neodesk_pack.py install   [--pack DIR] [--yes] [--no-reload] [--restart] [--wazuh-dir DIR]
    python3 neodesk_pack.py uninstall [--yes] [--no-reload] [--restart] [--wazuh-dir DIR]
    python3 neodesk_pack.py logtest   --vectors FILE [--base N] [--wazuh-dir DIR] [--quiet]
    python3 neodesk_pack.py reload    [--wazuh-dir DIR]
    python3 neodesk_pack.py selftest

What it guards against. Members of the wazuh group can already change
every rule and decoder of the manager, so this program doesn't defend the
contents of etc/rules and etc/decoders against them. What it guarantees,
running as root: it writes and deletes only in those two folders and in
its own state folder var/neodesk-pack, never follows a link inside the
Wazuh folder, and never replaces or removes a file it can't prove it
installed. It reads, besides those folders, only the pack folder,
etc/ossec.conf and what wazuh-analysisd and logtest answer.

A file is the pack's only when the record of the last install
(var/neodesk-pack/installed.json) names it with its hash. Any other file
under one of the pack's names (someone else's, or the pack's but edited
since, or there is no valid record) is refused by install and uninstall,
and nothing is changed. The state folder and its parents up to the Wazuh
folder must be root's and not writable by group or others. One base per
installation: a pack with another base than the installed one is refused
until the installed one is removed.

install checks the pack folder's manifest and files (exact shape, sizes
and hashes), copies them into the state folder and installs those copies.
It runs wazuh-analysisd -t before and after writing (a new warning 7617,
a rule whose parent is missing, or 7612, an id twice, fails the install),
sends every vector through logtest, saves the record, then reloads
analysisd (4.13 and later) or restarts the manager (asked first unless
--yes). Everything after the first write is undone when a later step
fails, the record included, and the manager loads the previous files
again.

logtest sends every vector through analysisd's logtest socket, the one
wazuh-logtest and the API's PUT /logtest use, with one session. A new
session reads the files on disk, so it checks a pack before analysisd
loads it. Each vector goes in as the JSON line (as a Wazuh agent reads it
from a file, or POST /events delivers it; Wazuh's JSON decoder) and in an
RFC 3164 frame of the program neodesk, as remoted hands it on after
taking off the <PRI> (the pack's decoder). It checks decoder, rule id
(base plus offset), level, groups, compliance tags and MITRE ids. A
site's own rule in etc/rules that hangs on the expected rule (if_sid,
directly or through other site rules there) counts as the expected rule
and is listed as an override.

reload asks analysisd to load rules and decoders again
(queue/sockets/analysis, command reload-ruleset), as the API's
PUT /manager/analysisd/reload does.

Exit status 0 on success, 1 when a check failed or something was refused,
2 when the arguments were wrong.
"""

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

MANIFEST_NAME = "neodesk-wazuh-content-pack"
MANIFEST = "manifest.json"
VECTORS = "neodesk_vectors.jsonl"
# The pack's files and the folders under the Wazuh folder they go to
TARGETS = {
    "0011-neodesk_decoders.xml": ("etc", "decoders"),
    "0011-neodesk_rules.xml": ("etc", "rules"),
}
KINDS = {"0011-neodesk_decoders.xml": ("decoders", "etc/decoders"),
         "0011-neodesk_rules.xml": ("rules", "etc/rules"), VECTORS: ("vectors", None)}
RECORD = "installed.json"
RECORD_SCHEMA = 1
SIZE = 1000
CUSTOM_FIRST, CUSTOM_LAST = 100000, 120000
SYSLOG_HEADER = "Dec  5 10:15:00 desk-01 "
COMPLIANCE = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc")
MAX_FILE = 64 << 20
MAX_MANIFEST = 1 << 20
RESTART_TIMEOUT = 600
# check.sh injects faults through this variable to prove the rollback;
# nothing sets it otherwise
FAULTS = set(filter(None, os.environ.get("NEODESK_PACK_TEST_FAULT", "").split(",")))
HEX64 = re.compile(r"^[0-9a-f]{64}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")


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


def fault(name):
    """Whether check.sh asked for this fault (once each)."""
    if name in FAULTS:
        FAULTS.discard(name)
        return True
    return False


# ---------------------------------------------------------------- files

def open_dir_at(parent_fd, name):
    """Open a folder below another without following a link."""
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)


def read_at(dir_fd, name, limit=MAX_FILE):
    """(bytes, stat) of a regular file, None when it's missing. Refuses a
    link, anything not a regular file and more than limit bytes, counted
    while reading."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None
        if e.errno == errno.ELOOP:
            raise Refused("%s is a symbolic link; not touching it" % name)
        raise Refused("can't open %s: %s" % (name, e.strerror))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("%s is not a regular file; not touching it" % name)
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > limit:
                raise Refused("%s is larger than %d bytes" % (name, limit))
            chunks.append(b)
        return b"".join(chunks), st
    finally:
        os.close(fd)


def write_at(dir_fd, name, data, mode, uid, gid):
    """Write through a temporary name in the same folder, with owner and
    mode set before it replaces the file."""
    tmp = ".%s.neodesk-%d-%s" % (name, os.getpid(), os.urandom(4).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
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


def remove_at(dir_fd, name):
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    os.fsync(dir_fd)


# ---------------------------------------------------------------- strict JSON

def strict_json(data, what):
    """Parse JSON that has no key twice and no NaN or Infinity."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("the key %r is there twice" % k)
            out[k] = v
        return out

    def constant(c):
        raise ValueError("%s is not a JSON number" % c)
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeDecodeError) as e:
        raise Refused("%s is not valid: %s" % (what, e))


def is_int(v):
    return type(v) is int


def shape(obj, keys, what, optional=()):
    """Refuse an object that is no object or has other keys than these."""
    if not isinstance(obj, dict):
        raise Refused("%s is not a JSON object" % what)
    missing = [k for k in keys if k not in obj]
    extra = [k for k in obj if k not in keys and k not in optional]
    if missing or extra:
        raise Refused("%s: %s" % (what, "; ".join(
            (["missing " + ", ".join(missing)] if missing else []) + (["unknown " + ", ".join(extra)] if extra else []))))


def check_manifest(m):
    """Refuse a manifest that isn't exactly the shape the export writes."""
    what = "the manifest"
    shape(m, ("name", "version", "sha256", "event_schema", "wazuh", "base", "rule_ids", "rules", "vectors", "files"), what)
    if m["name"] != MANIFEST_NAME:
        raise Refused("%s names %r, not NeoDesk's content pack" % (what, m["name"]))
    if not is_int(m["version"]) or m["version"] < 1:
        raise Refused("%s: version %r is not a positive number" % (what, m["version"]))
    if not isinstance(m["sha256"], str) or not HEX64.match(m["sha256"]):
        raise Refused("%s: sha256 %r is not a SHA-256 in hex" % (what, m["sha256"]))
    for key in ("event_schema", "rules", "vectors"):
        if not is_int(m[key]) or m[key] < 1:
            raise Refused("%s: %s %r is not a positive number" % (what, key, m[key]))
    shape(m["wazuh"], ("min", "below"), what + ": wazuh")
    for key in ("min", "below"):
        if not isinstance(m["wazuh"][key], str) or not VERSION.match(m["wazuh"][key]):
            raise Refused("%s: wazuh.%s %r is not a version" % (what, key, m["wazuh"][key]))
    base = m["base"]
    if not is_int(base) or not CUSTOM_FIRST <= base <= CUSTOM_LAST - SIZE + 1:
        raise Refused("%s: base %r is not a number from %d to %d" % (what, base, CUSTOM_FIRST, CUSTOM_LAST - SIZE + 1))
    shape(m["rule_ids"], ("first", "last"), what + ": rule_ids")
    if m["rule_ids"]["first"] != base or m["rule_ids"]["last"] != base + SIZE - 1:
        raise Refused("%s: rule_ids don't match the base" % what)
    files = m["files"]
    if not isinstance(files, list) or len(files) != len(KINDS):
        raise Refused("%s must list exactly %s" % (what, ", ".join(sorted(KINDS))))
    seen = set()
    for f in files:
        shape(f, ("name", "kind", "sha256", "size"), what + ": a file", optional=("dir",))
        name = f["name"]
        if name not in KINDS or name in seen:
            raise Refused("%s must list exactly %s, once each" % (what, ", ".join(sorted(KINDS))))
        seen.add(name)
        kind, folder = KINDS[name]
        if f["kind"] != kind or f.get("dir") != folder or (folder is None and "dir" in f):
            raise Refused("%s: %s has kind %r and folder %r" % (what, name, f["kind"], f.get("dir")))
        if not isinstance(f["sha256"], str) or not HEX64.match(f["sha256"]):
            raise Refused("%s: the hash of %s is not a SHA-256 in hex" % (what, name))
        if not is_int(f["size"]) or not 0 < f["size"] <= MAX_FILE:
            raise Refused("%s: the size of %s is not a number from 1 to %d" % (what, name, MAX_FILE))


def check_record(r):
    """Refuse a record of an install that isn't exactly what this program writes."""
    what = "the record of the last install (var/neodesk-pack/%s)" % RECORD
    if not isinstance(r, dict) or "schema" not in r:
        raise Refused("%s has no schema" % what)
    if not is_int(r["schema"]):
        raise Refused("%s: schema %r is not a number" % (what, r["schema"]))
    if r["schema"] > RECORD_SCHEMA:
        raise Refused("%s comes from a newer install.sh (schema %d); use that one" % (what, r["schema"]))
    if r["schema"] != RECORD_SCHEMA:
        raise Refused("%s has schema %d, which this install.sh doesn't know" % (what, r["schema"]))
    shape(r, ("schema", "version", "base", "sha256", "files", "installed"), what)
    if not is_int(r["version"]) or r["version"] < 1:
        raise Refused("%s: version %r" % (what, r["version"]))
    if not is_int(r["base"]) or not CUSTOM_FIRST <= r["base"] <= CUSTOM_LAST - SIZE + 1:
        raise Refused("%s: base %r" % (what, r["base"]))
    if not isinstance(r["sha256"], str) or not HEX64.match(r["sha256"]) or not isinstance(r["installed"], str):
        raise Refused("%s: sha256 or installed is malformed" % what)
    shape(r["files"], tuple(sorted(TARGETS)), what + ": files")
    for name, h in r["files"].items():
        if not isinstance(h, str) or not HEX64.match(h):
            raise Refused("%s: the hash of %s is malformed" % (what, name))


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
    if not isinstance(answer, dict):
        raise SocketError("an answer that is not a JSON object")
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


# ---------------------------------------------------------------- systemd

def unit_executables(execstart, environment):
    """The programs a unit's ExecStart runs, from `systemctl show -p
    ExecStart --value` and `-p Environment --value`: the path of each
    command, or for /usr/bin/env the program env starts, with ${VAR} and
    $VAR of the unit's environment filled in."""
    env = {}
    for word in environment.split():
        k, sep, v = word.partition("=")
        if sep:
            env[k] = v

    def expand(word):
        return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: env.get(m.group(1) or m.group(2), ""), word)

    out = []
    # One command per line, "{ path=... ; argv[]=... ; ... }"; ${VAR} in
    # argv has braces of its own
    blocks = [l.strip()[1:-1] for l in execstart.splitlines() if l.strip().startswith("{") and l.strip().endswith("}")]
    for block in blocks:
        path = re.search(r"(?:^|;)\s*path=([^;]*?)\s*(?:;|$)", block)
        argv = re.search(r"(?:^|;)\s*argv\[\]=([^;]*?)\s*(?:;|$)", block)
        if not path:
            continue
        exe = expand(path.group(1).strip())
        if os.path.basename(exe) == "env" and argv:
            words = [expand(w) for w in argv.group(1).split()[1:]]
            words = [w for w in words if not w.startswith("-") and "=" not in w]
            exe = words[0] if words else exe
        out.append(os.path.normpath(exe))
    return out


# ---------------------------------------------------------------- Wazuh

WARNING = re.compile(r"\((7617|7612)\): (.*)$")


class Wazuh:
    """One Wazuh installation: its folder, binaries, sockets and folders."""

    def __init__(self, root):
        self.root = os.path.normpath(os.path.abspath(root))
        self.analysisd = os.path.join(self.root, "bin", "wazuh-analysisd")
        self.control = os.path.join(self.root, "bin", "wazuh-control")
        self.logtest_socket = os.path.join(self.root, "queue", "sockets", "logtest")
        self.analysis_socket = os.path.join(self.root, "queue", "sockets", "analysis")
        self.root_fd = None

    def open(self):
        for p in (self.analysisd, self.control):
            if not os.access(p, os.X_OK):
                raise Refused("no Wazuh manager in %s (%s is missing); this runs on the manager" % (self.root, p))
        try:
            self.root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as e:
            raise Refused("can't open %s without following a link: %s" % (self.root, e.strerror))

    def folder(self, *parts):
        fd = self.root_fd
        opened = []
        try:
            for p in parts:
                fd = open_dir_at(fd, p)
                opened.append(fd)
        except OSError as e:
            for o in opened:
                os.close(o)
            raise Refused("can't open %s without following a link: %s" % (os.path.join(self.root, *parts), e.strerror))
        for o in opened[:-1]:
            os.close(o)
        return fd

    def version(self):
        try:
            out = subprocess.run([self.control, "info", "-v"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 universal_newlines=True, timeout=60).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            out = ""
        v = out.lstrip("v")
        if not VERSION.match(v.split("-")[0]):
            raise Refused("can't tell the Wazuh version (%s info -v said %r)" % (self.control, out))
        return v

    def cluster_worker(self):
        fd = self.folder("etc")
        try:
            got = read_at(fd, "ossec.conf", limit=MAX_FILE)
        finally:
            os.close(fd)
        conf = got[0].decode("utf-8", "replace") if got else ""
        for block in re.findall(r"<cluster>(.*?)</cluster>", conf, re.S):
            if re.search(r"<disabled>\s*no\s*</disabled>", block) and re.search(r"<node_type>\s*worker\s*</node_type>", block):
                return True
        return False

    def test_config(self):
        """wazuh-analysisd -t: (ok, lines worth showing, warnings 7617 and 7612)."""
        try:
            p = subprocess.run([self.analysisd, "-t"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True, timeout=300, cwd=self.root)
        except (OSError, subprocess.SubprocessError) as e:
            return False, ["wazuh-analysisd -t didn't run: %s" % e], set()
        lines = [l for l in p.stdout.splitlines() if "INFO:" not in l and l.strip()]
        warnings = set()
        for l in lines:
            m = WARNING.search(l)
            if m:
                warnings.add("(%s): %s" % (m.group(1), m.group(2).strip()))
        return p.returncode == 0, lines, warnings

    def reload(self):
        """(ok, message) of a reload-ruleset request to analysisd."""
        if fault("reload-fail"):
            return False, "analysisd refused to reload: (fault injected by the test)"
        try:
            answer = ask(self.analysis_socket, {"version": 1, "origin": {"module": "neodesk-pack"},
                                                "command": "reload-ruleset"}, data_only=False)
        except (SocketError, OSError, ValueError) as e:
            return False, "can't ask analysisd to reload: %s" % e
        data = answer.get("data") or []
        if isinstance(data, str):
            data = [data]
        if answer.get("error", 1) != 0:
            return False, "analysisd refused to reload: %s" % ("; ".join(map(str, data)) or answer.get("message", "no reason given"))
        return True, "; ".join("warning: %s" % w for w in data)

    def systemd_unit(self):
        """Whether the wazuh-manager unit runs this folder's wazuh-control."""
        try:
            def show(prop):
                return subprocess.run(["systemctl", "show", "wazuh-manager", "-p", prop, "--value"],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      universal_newlines=True, timeout=30).stdout
            execstart, environment = show("ExecStart"), show("Environment")
        except (OSError, subprocess.SubprocessError):
            return False
        return self.control in unit_executables(execstart, environment)

    def restart(self):
        """(ok, message): restart this installation's manager, through its
        systemd unit when the unit runs this folder's wazuh-control."""
        try:
            if fault("restart-timeout"):
                raise subprocess.TimeoutExpired("restart", RESTART_TIMEOUT)
            if self.systemd_unit():
                p = subprocess.run(["systemctl", "restart", "wazuh-manager"], timeout=RESTART_TIMEOUT)
            else:
                p = subprocess.run([self.control, "restart"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=RESTART_TIMEOUT)
        except subprocess.TimeoutExpired:
            return False, "the restart didn't finish within %d s" % RESTART_TIMEOUT
        except OSError as e:
            return False, "the restart didn't run: %s" % e
        return p.returncode == 0, "" if p.returncode == 0 else "the restart ended with status %d" % p.returncode


# ---------------------------------------------------------------- state

class State:
    """var/neodesk-pack: the lock, the record, the staging copies."""

    def __init__(self, wazuh):
        self.wazuh = wazuh
        self.fd = None
        self.lock_fd = None

    def open(self):
        w = self.wazuh
        var = w.folder("var")

        def safe(path, fd):
            st = os.fstat(fd)
            if st.st_uid != 0 or st.st_mode & 0o022:
                raise Refused("%s must be root's and not writable by group or others (owner %d, mode %o)"
                              % (path, st.st_uid, stat.S_IMODE(st.st_mode)))
        safe(w.root, w.root_fd)
        safe(w.root + "/var", var)
        try:
            os.mkdir("neodesk-pack", 0o700, dir_fd=var)
        except FileExistsError:
            pass
        try:
            self.fd = open_dir_at(var, "neodesk-pack")
        except OSError as e:
            raise Refused("can't open %s/var/neodesk-pack without following a link: %s" % (w.root, e.strerror))
        finally:
            os.close(var)
        safe(w.root + "/var/neodesk-pack", self.fd)
        self.lock_fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused("another run of install.sh holds %s/var/neodesk-pack/lock; wait for it" % w.root)

    def record(self):
        """(record or None, raw bytes or None)."""
        got = read_at(self.fd, RECORD, limit=MAX_MANIFEST)
        if got is None:
            return None, None
        try:
            r = strict_json(got[0], "the record of the last install (var/neodesk-pack/%s)" % RECORD)
            check_record(r)
        except Refused as e:
            raise Refused("%s. Nothing was changed. If the files under the pack's names in etc/rules and "
                          "etc/decoders are the pack's, move them and %s/var/neodesk-pack/%s away, then run this again"
                          % (e, self.wazuh.root, RECORD))
        return r, got[0]

    def put_record(self, raw):
        """Write the record's bytes, or remove it for None."""
        if fault("record-save"):
            raise OSError(errno.EIO, "can't save the record (fault injected by the test)")
        if raw is None:
            remove_at(self.fd, RECORD)
        else:
            write_at(self.fd, RECORD, raw, 0o600, 0, 0)

    def staging(self):
        name = "staging-%d-%s" % (os.getpid(), os.urandom(4).hex())
        os.mkdir(name, 0o700, dir_fd=self.fd)
        return name, open_dir_at(self.fd, name)

    def drop_staging(self, name, fd):
        for entry in os.listdir(fd):
            os.unlink(entry, dir_fd=fd)
        os.close(fd)
        os.rmdir(name, dir_fd=self.fd)


# ---------------------------------------------------------------- the pack

def load_pack(pack_dir, staging_fd):
    """Read the pack folder (no link, exact manifest, sizes and hashes),
    copy its files into the staging folder and return (manifest, files),
    the files read back from the copies."""
    try:
        pfd = os.open(pack_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused("%s is a symbolic link or no folder; name the pack folder itself" % pack_dir)
        raise Refused("no pack folder %s: %s" % (pack_dir, e.strerror))
    try:
        got = read_at(pfd, MANIFEST, limit=MAX_MANIFEST)
        if got is None:
            raise Refused("there is no %s in %s" % (MANIFEST, pack_dir))
        m = strict_json(got[0], "the manifest in " + pack_dir)
        check_manifest(m)
        sizes = {f["name"]: f["size"] for f in m["files"]}
        for name in sorted(KINDS):
            got = read_at(pfd, name, limit=sizes[name])
            if got is None:
                raise Refused("%s is missing from the pack in %s" % (name, pack_dir))
            write_at(staging_fd, name, got[0], 0o600, 0, 0)
    finally:
        os.close(pfd)
    files = {}
    for f in m["files"]:
        data = read_at(staging_fd, f["name"], limit=f["size"])[0]
        if len(data) != f["size"] or sha256(data) != f["sha256"]:
            raise Refused("%s doesn't match the manifest's size and hash: export the pack again" % f["name"])
        files[f["name"]] = data
    return m, files


class Target:
    """One of the pack's files on the manager, as it was before the run."""

    def __init__(self, wazuh, name):
        self.name = name
        self.path = os.path.join(wazuh.root, *TARGETS[name], name)
        self.dir_fd = wazuh.folder(*TARGETS[name])
        got = read_at(self.dir_fd, name)
        self.old, self.old_st = got if got else (None, None)

    def write(self, data):
        # The folder's group, as Wazuh's own files have it; read by analysisd
        st = os.fstat(self.dir_fd)
        write_at(self.dir_fd, self.name, data, 0o660, 0, st.st_gid)

    def put_back(self):
        if self.old is None:
            remove_at(self.dir_fd, self.name)
        else:
            write_at(self.dir_fd, self.name, self.old, stat.S_IMODE(self.old_st.st_mode),
                     self.old_st.st_uid, self.old_st.st_gid)


def confirm(targets, record):
    """Refuse a file under a pack name the record doesn't confirm."""
    for t in targets:
        if t.old is None:
            continue
        if record is None:
            raise Refused("%s has the pack's name, but no record of an install confirms it is the pack's. "
                          "Move it away (it isn't the pack's), then run this again" % t.path)
        if sha256(t.old) != record["files"][t.name]:
            raise Refused("%s differs from the file pack version %d installed. Move it away, or put back the "
                          "pack's file, then run this again" % (t.path, record["version"]))


# ---------------------------------------------------------------- logtest

def site_parents(rules_fd, skip):
    """if_sid parents of every rule in etc/rules but the pack's: {id: [ids]}."""
    parents = {}
    for name in sorted(os.listdir(rules_fd)):
        if not name.endswith(".xml") or name in skip:
            continue
        try:
            got = read_at(rules_fd, name)
        except Refused:
            continue
        if not got:
            continue
        text = re.sub(r"<!--.*?-->", "", got[0].decode("utf-8", "replace"), flags=re.S)
        for m in re.finditer(r"<rule\b([^>]*)>(.*?)</rule>", text, re.S):
            rid = re.search(r"\bid\s*=\s*[\"'](\d+)[\"']", m.group(1))
            if not rid:
                continue
            ids = []
            for sid in re.findall(r"<if_sid>([^<]*)</if_sid>", m.group(2)):
                ids += [int(x) for x in re.split(r"[\s,]+", sid.strip()) if x.isdigit()]
            parents[int(rid.group(1))] = ids
    return parents


def hangs_on(rule_id, expected_id, parents, base):
    """Whether a site rule hangs on the expected rule through site rules."""
    seen, todo = set(), [rule_id]
    while todo:
        r = todo.pop()
        if r in seen or base <= r < base + SIZE:
            continue
        seen.add(r)
        for p in parents.get(r, []):
            if p == expected_id:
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


def run_logtest(wazuh, vectors_data, base, modes, quiet, max_failures):
    """Send every vector; return the number of failed checks."""
    vectors = [json.loads(line) for line in vectors_data.decode("utf-8").splitlines() if line.strip()]
    if not vectors:
        raise Refused("there are no vectors")
    rules_fd = wazuh.folder("etc", "rules")
    try:
        parents = site_parents(rules_fd, set(TARGETS))
    finally:
        os.close(rules_fd)
    session = Session(wazuh.logtest_socket)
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


# ---------------------------------------------------------------- install

def ask_restart(args, version):
    if args.yes:
        return True
    if not sys.stdin.isatty():
        say("this needs a restart of the Wazuh manager (Wazuh %s, or --restart); the files are installed and checked." % version)
        say("Restart the manager when it suits you, or run this again with --yes")
        return False
    sys.stdout.write("This needs a restart of the Wazuh manager (Wazuh %s). Restart it now? [y/N] " % version)
    sys.stdout.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def load(args, wazuh, version):
    """Have the manager load the files on disk: (ok, message, loaded) where
    loaded says whether the manager was asked to load them."""
    if args.no_reload:
        return True, "the manager reads the files at its next reload or restart", False
    if not args.restart and version_tuple(version) >= (4, 13, 0):
        ok, msg = wazuh.reload()
        return ok, ("analysisd reloaded the rules and decoders" + ("; " + msg if msg else "")) if ok else msg, True
    if not ask_restart(args, version):
        return True, "not restarted; the files load at the next restart", False
    say("restarting the Wazuh manager")
    ok, msg = wazuh.restart()
    return ok, "the manager restarted" if ok else msg, True


def transaction(args, wazuh, version, state, targets, writes, record_raw, old_record_raw, check_vectors):
    """Write, check, save the record, load. Any failure after the first
    write puts the files and the record back and loads the old files."""
    before_ok, before_lines, before = wazuh.test_config()
    if not before_ok:
        raise Refused("wazuh-analysisd -t fails before anything was changed; fix that first:\n  " + "\n  ".join(before_lines))
    loaded = False
    try:
        for t, data in writes:
            if data is None:
                remove_at(t.dir_fd, t.name)
            else:
                t.write(data)
        ok, lines, after = wazuh.test_config()
        new = sorted(after - before)
        if not ok:
            for l in lines:
                warn("  " + l)
            raise Refused("wazuh-analysisd -t fails with the change")
        if new:
            for w in new:
                warn("  " + w)
            raise Refused("Wazuh warns about rules it would drop or skip that it didn't before (above)%s"
                          % ("; remove or change those rules of yours first" if args.uninstall else ""))
        if check_vectors is not None:
            say("sending the pack's vectors through logtest")
            if run_logtest(wazuh, check_vectors, args.base, ["json", "syslog"], True, 40):
                raise Refused("logtest doesn't raise the rules the pack expects")
        state.put_record(record_raw)
        ok, msg, loaded = load(args, wazuh, version)
        if not ok:
            raise Refused(msg)
        say(msg)
        return True
    except BaseException as e:
        warn(str(e) or type(e).__name__)
        warn("putting the previous files and record back")
        try:
            for t in targets:
                t.put_back()
            state.put_record(old_record_raw)
        except BaseException as e2:
            warn("putting them back failed too: %s; look at %s and var/neodesk-pack" % (e2, wazuh.root))
            raise
        ok, lines, _ = wazuh.test_config()
        warn("the previous files are back; wazuh-analysisd -t %s" % ("passes" if ok else "fails:\n  " + "\n  ".join(lines)))
        if loaded:
            ok, msg, _ = load(args, wazuh, version)
            warn(("the manager loaded the previous files: " + msg) if ok else
                 "the manager didn't load the previous files: %s; look at %s/logs/ossec.log" % (msg, wazuh.root))
        if isinstance(e, Exception):
            return False
        raise


def install(args):
    wazuh = Wazuh(args.wazuh_dir)
    wazuh.open()
    if os.geteuid() != 0:
        raise Refused("run it as root: it writes to %s/etc" % wazuh.root)
    version = wazuh.version()
    if wazuh.cluster_worker():
        raise Refused("this manager is a cluster worker: install the pack on the master, which copies the files to the workers")
    state = State(wazuh)
    state.open()
    record, record_raw = state.record()
    targets = [Target(wazuh, n) for n in sorted(TARGETS)]
    confirm(targets, record)

    if args.uninstall:
        present = [t for t in targets if t.old is not None]
        if not present and record is None:
            say("the pack is not installed; nothing to remove")
            return 0
        args.base = record["base"] if record else 0
        say("removing %s" % (", ".join(t.path for t in present) or "the record of the install"))
        if transaction(args, wazuh, version, state, targets, [(t, None) for t in present], None, record_raw, None):
            say("done; the pack is removed")
            return 0
        return 1

    staging_name, staging_fd = state.staging()
    try:
        m, files = load_pack(os.path.abspath(args.pack), staging_fd)
        if version_tuple(version) < version_tuple(m["wazuh"]["min"]):
            raise Refused("Wazuh %s is older than the pack needs (%s)" % (version, m["wazuh"]["min"]))
        if version_tuple(version) >= version_tuple(m["wazuh"]["below"]):
            raise Refused("Wazuh %s is not 4.x; this pack is for 4.x" % version)
        if record is not None and record["base"] != m["base"]:
            raise Refused("the installed pack uses rule ids from %d, this one from %d: remove the installed one "
                          "first (install.sh --uninstall), then install this one" % (record["base"], m["base"]))
        args.base = m["base"]
        new_record = {"schema": RECORD_SCHEMA, "version": m["version"], "base": m["base"], "sha256": m["sha256"],
                      "files": {n: sha256(files[n]) for n in sorted(TARGETS)},
                      "installed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        raw = (json.dumps(new_record, indent=2, sort_keys=True) + "\n").encode()
        say("installing pack version %d (rule ids %d to %d)" % (m["version"], m["base"], m["base"] + SIZE - 1))
        if transaction(args, wazuh, version, state, targets, [(t, files[t.name]) for t in targets], raw, record_raw,
                       files[VECTORS]):
            say("done; pack version %d is installed" % m["version"])
            return 0
        return 1
    finally:
        state.drop_staging(staging_name, staging_fd)


# ---------------------------------------------------------------- selftest

def selftest():
    """The parsers and checks that need no Wazuh. check.sh runs it."""
    problems = []

    def expect_refused(what, fn):
        try:
            fn()
        except Refused:
            return
        problems.append(what + " was taken")

    unit = ("{ path=/usr/bin/env ; argv[]=/usr/bin/env ${DIRECTORY}/bin/wazuh-control start ; ignore_errors=no ; "
            "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }")
    if unit_executables(unit, "DIRECTORY=/var/ossec") != ["/var/ossec/bin/wazuh-control"]:
        problems.append("the unit Wazuh ships doesn't run /var/ossec/bin/wazuh-control: %r"
                        % unit_executables(unit, "DIRECTORY=/var/ossec"))
    for text, env in (
            ("{ path=/opt/wazuh/bin/wazuh-control ; argv[]=/opt/wazuh/bin/wazuh-control start ; status=0/0 }", ""),
            ("{ path=/var/ossec/bin/wazuh-control-old ; argv[]=/var/ossec/bin/wazuh-control-old start ; status=0/0 }", ""),
            ("{ path=/bin/sh ; argv[]=/bin/sh -c /var/ossec/bin/wazuh-control start ; status=0/0 }", ""),
            (unit, "DIRECTORY=/opt/other")):
        if "/var/ossec/bin/wazuh-control" in unit_executables(text, env):
            problems.append("a unit that doesn't run /var/ossec/bin/wazuh-control was taken for it: %s %s" % (text, env))
    if unit_executables("{ path=/var/ossec/bin/wazuh-control ; argv[]=/var/ossec/bin/wazuh-control start ; status=0/0 }",
                        "") != ["/var/ossec/bin/wazuh-control"]:
        problems.append("a unit that runs wazuh-control directly was not taken")

    good = {"name": MANIFEST_NAME, "version": 3, "sha256": "a" * 64, "event_schema": 1,
            "wazuh": {"min": "4.10.0", "below": "5.0.0"}, "base": 117000, "rule_ids": {"first": 117000, "last": 117999},
            "rules": 439, "vectors": 1779, "files": [
                {"name": "0011-neodesk_decoders.xml", "kind": "decoders", "dir": "etc/decoders", "sha256": "b" * 64, "size": 1},
                {"name": "0011-neodesk_rules.xml", "kind": "rules", "dir": "etc/rules", "sha256": "c" * 64, "size": 1},
                {"name": VECTORS, "kind": "vectors", "sha256": "d" * 64, "size": 1}]}
    try:
        check_manifest(strict_json(json.dumps(good).encode(), "m"))
    except Refused as e:
        problems.append("a good manifest was refused: %s" % e)

    def variant(change):
        m = json.loads(json.dumps(good))
        change(m)
        return lambda: check_manifest(strict_json(json.dumps(m).encode(), "m"))
    expect_refused("a manifest with an unknown key", variant(lambda m: m.update(extra=1)))
    expect_refused("a manifest without a name", variant(lambda m: m.pop("name")))
    expect_refused("a manifest whose wazuh is no object", variant(lambda m: m.update(wazuh="4.10")))
    expect_refused("a manifest with a string base", variant(lambda m: m.update(base="117000")))
    expect_refused("a manifest with a fractional base", variant(lambda m: m.update(base=117000.5)))
    expect_refused("a manifest with a base out of range", variant(lambda m: m.update(base=119500)))
    expect_refused("a manifest with a file left out", variant(lambda m: m["files"].pop()))
    expect_refused("a manifest with a file twice", variant(lambda m: m["files"].__setitem__(2, m["files"][1])))
    expect_refused("a manifest naming another path", variant(lambda m: m["files"][0].update(name="../../etc/passwd")))
    expect_refused("a manifest with a file of an unknown key", variant(lambda m: m["files"][0].update(mode=511)))
    expect_refused("a manifest that is a list", lambda: check_manifest(strict_json(b"[]", "m")))
    expect_refused("JSON with a key twice", lambda: strict_json(b'{"name": "a", "name": "b"}', "m"))
    expect_refused("JSON with NaN", lambda: strict_json(b'{"base": NaN}', "m"))
    expect_refused("bytes that are no UTF-8", lambda: strict_json(b'{"name": "\xff"}', "m"))

    rec = {"schema": 1, "version": 3, "base": 117000, "sha256": "a" * 64, "installed": "2026-12-06T00:00:00Z",
           "files": {n: "b" * 64 for n in TARGETS}}
    try:
        check_record(json.loads(json.dumps(rec)))
    except Refused as e:
        problems.append("a good record was refused: %s" % e)
    for what, change in (("a record of a newer schema", lambda r: r.update(schema=2)),
                         ("a record without a schema", lambda r: r.pop("schema")),
                         ("a record with an unknown key", lambda r: r.update(extra=1)),
                         ("a record without a file", lambda r: r["files"].pop("0011-neodesk_rules.xml")),
                         ("a record with a bad hash", lambda r: r["files"].update({"0011-neodesk_rules.xml": "x"}))):
        r = json.loads(json.dumps(rec))
        change(r)
        expect_refused(what, lambda r=r: check_record(r))

    line = "2026/12/06 01:01:33 wazuh-analysisd: WARNING: (7617): Signature ID '117575' was not found and will be ignored"
    m = WARNING.search(line)
    if not m or m.group(1) != "7617":
        problems.append("warning 7617 not recognised")
    for p in problems:
        print("FAIL selftest: " + p)
    print("selftest: %s" % ("%d problems" % len(problems) if problems else "passed"))
    return 1 if problems else 0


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
    sub.add_parser("selftest")
    args = p.parse_args()
    if not args.command:
        p.print_help()
        return 2
    signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == "selftest":
            return selftest()
        if args.command in ("install", "uninstall"):
            args.uninstall = args.command == "uninstall"
            return install(args)
        wazuh = Wazuh(args.wazuh_dir)
        wazuh.open()
        if args.command == "reload":
            ok, msg = wazuh.reload()
            print(("analysisd reloaded the rules and decoders" + ("; " + msg if msg else "")) if ok else msg)
            return 0 if ok else 1
        modes = [m.strip() for m in args.modes.split(",") if m.strip()]
        if not modes or any(m not in ("json", "syslog") for m in modes):
            raise Refused("--modes takes json, syslog or both")
        with open(args.vectors, "rb") as f:
            data = f.read()
        return 1 if run_logtest(wazuh, data, args.base, modes, args.quiet, args.max_failures) else 0
    except Refused as e:
        warn(str(e))
        return 1
    except KeyboardInterrupt:
        warn("stopped")
        return 130


if __name__ == "__main__":
    sys.exit(main())
