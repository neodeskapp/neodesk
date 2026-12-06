#!/usr/bin/env bash
# Install, update or remove the NeoDesk content pack on a Wazuh 4.x
# manager: rules and a decoder for the events NeoDesk sends to Wazuh.
#
#   sudo ./install.sh [--pack DIR] [--yes] [--no-reload]
#   sudo ./install.sh --uninstall [--yes] [--no-reload]
#
# It copies neodesk_decoders.xml and neodesk_rules.xml into
# /var/ossec/etc/decoders and /var/ossec/etc/rules, checks the
# configuration with wazuh-analysisd -t, sends every vector of the pack
# through logtest, and then has the manager load the rules: a reload on
# Wazuh 4.13 and later, a restart of the manager before (it asks first
# unless --yes). When any step fails it puts the files back as they were.
# It touches only files whose names start with neodesk.
#
# Options:
#   --pack DIR      the pack to install (default: pack/ next to this script,
#                   or a folder from `neodesk-server wazuh pack export`)
#   --uninstall     remove the pack's files instead
#   --yes           restart the manager without asking where a restart is needed
#   --no-reload     install and check, but leave the reload or restart to you
#   --restart       restart the manager even where a reload would do
#   --wazuh-dir DIR Wazuh's install folder (default /var/ossec)
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
pack_dir="$script_dir/pack"
wazuh_dir=/var/ossec
uninstall=no
yes=no
reload=yes
force_restart=no

usage() {
    sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --pack) pack_dir="${2:?--pack needs a folder}"; shift 2 ;;
        --pack=*) pack_dir="${1#--pack=}"; shift ;;
        --wazuh-dir) wazuh_dir="${2:?--wazuh-dir needs a folder}"; shift 2 ;;
        --wazuh-dir=*) wazuh_dir="${1#--wazuh-dir=}"; shift ;;
        --uninstall) uninstall=yes; shift ;;
        --yes|-y) yes=yes; shift ;;
        --no-reload) reload=no; shift ;;
        --restart) force_restart=yes; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "install.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    esac
done

say() { printf 'install.sh: %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# The files of the pack and where Wazuh reads them. Only these names are
# ever written or removed.
files=(neodesk_decoders.xml neodesk_rules.xml)
target_of() {
    case "$1" in
        neodesk_decoders.xml) printf '%s\n' "$wazuh_dir/etc/decoders/$1" ;;
        neodesk_rules.xml) printf '%s\n' "$wazuh_dir/etc/rules/$1" ;;
        *) return 1 ;;
    esac
}

analysisd="$wazuh_dir/bin/wazuh-analysisd"
python="$wazuh_dir/framework/python/bin/python3"
[ -x "$analysisd" ] || die "no Wazuh manager in $wazuh_dir ($analysisd is missing); this runs on the manager"
[ -x "$python" ] || die "Wazuh's Python is missing ($python)"
[ "$(id -u)" = 0 ] || die "run it as root: it writes to $wazuh_dir/etc"

# The manager's version, as v4.14.11
version="$("$wazuh_dir/bin/wazuh-control" info -v 2>/dev/null || true)"
if [ -z "$version" ] && [ -f /etc/ossec-init.conf ]; then
    version="$(sed -n 's/^VERSION="\(.*\)"/\1/p' /etc/ossec-init.conf)"
fi
version="${version#v}"
[ -n "$version" ] || die "can't tell the Wazuh version ($wazuh_dir/bin/wazuh-control info -v said nothing)"
# version_at_least <version> <minimum>
version_at_least() {
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

# A worker gets the rule files from the master, which overwrites them
cluster_type="$(sed -n '/<cluster>/,/<\/cluster>/p' "$wazuh_dir/etc/ossec.conf" |
    sed -n 's:.*<node_type>\(.*\)</node_type>.*:\1:p' | head -n1)"
cluster_disabled="$(sed -n '/<cluster>/,/<\/cluster>/p' "$wazuh_dir/etc/ossec.conf" |
    sed -n 's:.*<disabled>\(.*\)</disabled>.*:\1:p' | head -n1)"
if [ "$cluster_disabled" = no ] && [ "$cluster_type" = worker ]; then
    die "this manager is a cluster worker: install the pack on the master, which copies the files to the workers"
fi

# The owner Wazuh gives its own custom files (local_rules.xml), else the
# folder's
owner="$(stat -c '%U:%G' "$wazuh_dir/etc/rules/local_rules.xml" 2>/dev/null || stat -c '%U:%G' "$wazuh_dir/etc/rules")"

if [ "$uninstall" = no ]; then
    pack_dir="$(cd -- "$pack_dir" 2>/dev/null && pwd)" || die "no pack folder $pack_dir"
    manifest="$pack_dir/manifest.json"
    [ -f "$manifest" ] || die "no manifest.json in $pack_dir"
    # The manifest's version, base, Wazuh range and file hashes; every
    # file of the pack must be there with its hash
    pack_info="$("$python" - "$pack_dir" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
m = json.load(open(os.path.join(d, "manifest.json")))
for f in m["files"]:
    p = os.path.join(d, f["name"])
    if not os.path.isfile(p):
        sys.exit("%s is missing from the pack" % f["name"])
    if hashlib.sha256(open(p, "rb").read()).hexdigest() != f["sha256"]:
        sys.exit("%s doesn't match the manifest's hash: export the pack again" % f["name"])
print(m["version"], m["base"], m["wazuh"]["min"], m["wazuh"]["below"])
PY
)" || die "the pack in $pack_dir is broken"
    read -r pack_version base min_wazuh below_wazuh <<<"$pack_info"
    version_at_least "$version" "$min_wazuh" || die "Wazuh $version is older than the pack needs ($min_wazuh)"
    if version_at_least "$version" "$below_wazuh"; then
        die "Wazuh $version is not 4.x; this pack is for 4.x"
    fi
    for f in "${files[@]}"; do
        [ -f "$pack_dir/$f" ] || die "$f is missing from the pack"
    done
fi

backup="$(mktemp -d "${TMPDIR:-/tmp}/neodesk-wazuh-pack.XXXXXX")"
changed=no

# rollback puts back every file as it was before this run
rollback() {
    local f target
    for f in "${files[@]}"; do
        target="$(target_of "$f")"
        if [ -f "$backup/$f" ]; then
            cp -p -- "$backup/$f" "$target"
        else
            rm -f -- "$target"
        fi
    done
}

cleanup() {
    local status=$?
    if [ "$changed" = yes ] && [ "$status" -ne 0 ]; then
        say "putting the previous files back"
        rollback
        if "$analysisd" -t >/dev/null 2>&1; then
            say "the previous files are back and the configuration checks out"
        else
            say "the previous files are back, but wazuh-analysisd -t still fails: look at $wazuh_dir/logs/ossec.log" >&2
        fi
    fi
    rm -rf -- "$backup"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "${files[@]}"; do
    target="$(target_of "$f")"
    if [ -f "$target" ]; then
        cp -p -- "$target" "$backup/$f"
    fi
done

# check runs wazuh-analysisd -t and prints its errors when it fails. A
# rule whose if_sid names a rule that is gone doesn't fail the check:
# Wazuh warns (7617) and drops that rule. check prints those warnings and
# sets dangling.
dangling=""
check() {
    local out
    if ! out="$("$analysisd" -t 2>&1)"; then
        printf '%s\n' "$out" | grep -Ev 'INFO:' >&2 || true
        return 1
    fi
    dangling="$(printf '%s\n' "$out" | grep -E '\(7617\)' || true)"
    if [ -n "$dangling" ]; then
        printf '%s\n' "$dangling" >&2
    fi
}

check || die "wazuh-analysisd -t fails before anything was changed; fix that first"

if [ "$uninstall" = yes ]; then
    found=no
    for f in "${files[@]}"; do
        [ -f "$backup/$f" ] && found=yes
    done
    [ "$found" = yes ] || { say "the pack is not installed; nothing to remove"; exit 0; }
    changed=yes
    for f in "${files[@]}"; do
        rm -f -- "$(target_of "$f")"
    done
    say "removed the pack's files; checking the configuration"
    check || die "without the pack wazuh-analysisd -t fails"
    [ -z "$dangling" ] || die "rules of your own hang on the pack's rules (above); Wazuh would drop them: remove or change them first"
else
    changed=yes
    for f in "${files[@]}"; do
        install -m 0660 -o "${owner%%:*}" -g "${owner##*:}" -- "$pack_dir/$f" "$(target_of "$f")"
    done
    say "copied pack version $pack_version (rule ids $base to $((base + 999))); checking the configuration"
    check || die "wazuh-analysisd -t fails with the pack"
    [ -z "$dangling" ] || say "warning: Wazuh drops the rules above, which hang on rules that aren't there"
    say "sending the pack's vectors through logtest"
    "$python" "$script_dir/analysisd.py" logtest --vectors "$pack_dir/neodesk_vectors.jsonl" --base "$base" --quiet ||
        die "logtest doesn't raise the rules the pack expects"
fi

if [ "$reload" = no ]; then
    changed=no
    say "done; the manager reads the files at its next reload or restart"
    exit 0
fi

restart_manager() {
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet wazuh-manager 2>/dev/null; then
        systemctl restart wazuh-manager
    else
        "$wazuh_dir/bin/wazuh-control" restart >/dev/null 2>&1
    fi
}

if [ "$force_restart" = no ] && version_at_least "$version" 4.13.0; then
    if ! "$python" "$script_dir/analysisd.py" reload; then
        rollback
        "$python" "$script_dir/analysisd.py" reload >/dev/null 2>&1 || true
        changed=no
        die "analysisd refused the new rules; the previous files are back and loaded"
    fi
else
    if [ "$yes" = no ]; then
        if [ ! -t 0 ]; then
            changed=no
            say "Wazuh $version reads new rules only when the manager restarts. Restart it when it suits you:"
            say "  systemctl restart wazuh-manager   (or $wazuh_dir/bin/wazuh-control restart)"
            say "or run this again with --yes to restart now. The files are installed and checked."
            exit 0
        fi
        printf 'This needs a restart of the Wazuh manager (Wazuh %s). Restart it now? [y/N] ' "$version"
        read -r answer
        case "$answer" in
            y|Y|yes|Yes) ;;
            *)
                changed=no
                say "not restarted; the files are installed and checked and load at the next restart"
                exit 0
                ;;
        esac
    fi
    say "restarting the Wazuh manager"
    if ! restart_manager; then
        rollback
        restart_manager || true
        changed=no
        die "the manager didn't restart with the new rules; the previous files are back"
    fi
fi
changed=no
if [ "$uninstall" = yes ]; then
    say "done; the pack is removed"
else
    say "done; pack version $pack_version is installed"
fi
