#!/usr/bin/env bash
# Install, update or remove the NeoDesk content pack on a Wazuh 4.x
# manager: rules, correlation rules, decoders and lists for the events
# NeoDesk sends to Wazuh and for the device audit file NeoDesk apps write.
#
#   sudo bash install.sh [--pack DIR] [--yes] [--no-reload] [--restart]
#   sudo bash install.sh --uninstall [--yes] [--no-reload] [--restart]
#
# It checks the pack against its manifest, installs
# 0005-neodesk_device_decoders.xml and 0011-neodesk_decoders.xml into
# /var/ossec/etc/decoders, 0011-neodesk_rules.xml,
# 0012-neodesk_correlation.xml and 1000-neodesk_endpoint.xml into
# /var/ossec/etc/rules, the lists neodesk-* into /var/ossec/etc/lists
# where none are yet (a list with entries is kept), and declares the
# lists in ossec.conf between two marked lines inside the ruleset section.
# An endpoint rule whose Wazuh rule it hangs on isn't on the manager
# (117911 on Wazuh 4.10) is left out and named; a neodesk-servers entry
# that can never match (upper case, an uncompressed IPv6 address) is
# named with a warning.
# It checks the configuration with wazuh-analysisd -t, sends every vector
# and the sequences of the correlation rules that need no list entries
# through logtest, and then has the manager load the rules: a reload on
# Wazuh 4.13 and later, a restart of the manager before (it asks first
# unless --yes). When any step fails it puts the previous files,
# ossec.conf and its record back. It replaces or removes only files and
# lines its record of the last install (/var/ossec/var/neodesk-pack)
# names with their hash, and refuses any other file under those names and
# marked lines edited by hand.
#
# Options:
#   --pack DIR      the pack to install (default: pack/ next to this script,
#                   or a folder from `neodesk-server wazuh pack export`)
#   --uninstall     remove the pack's files instead
#   --yes           restart the manager without asking where a restart is needed
#   --no-reload     install and check, but leave the reload or restart to you
#   --restart       restart the manager even where a reload would do
#   --wazuh-dir DIR Wazuh's install folder (default /var/ossec)
#
# The work is done by neodesk_pack.py next to this script, with Wazuh's
# own Python.

# Plain sh stops at the first Bash feature below; say why first
if [ -z "${BASH_VERSION:-}" ]; then
    echo "install.sh: run it with Bash: sudo bash install.sh" >&2
    exit 2
fi
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
wazuh_dir=/var/ossec
command=install
args=()
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) sed -n '2,/^# own Python/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        --uninstall) command=uninstall; shift ;;
        --wazuh-dir) wazuh_dir="${2:?--wazuh-dir needs a folder}"; args+=(--wazuh-dir "$2"); shift 2 ;;
        --wazuh-dir=*) wazuh_dir="${1#--wazuh-dir=}"; args+=("$1"); shift ;;
        --pack)
            [ "$command" = install ] || { echo "install.sh: --pack goes with an install, not --uninstall" >&2; exit 2; }
            args+=(--pack "${2:?--pack needs a folder}"); shift 2 ;;
        --pack=*|--yes|-y|--no-reload|--restart) args+=("$1"); shift ;;
        *) echo "install.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    esac
done

python="$wazuh_dir/framework/python/bin/python3"
if [ ! -x "$python" ]; then
    echo "install.sh: no Wazuh manager in $wazuh_dir ($python is missing); this runs on the manager" >&2
    exit 1
fi
exec "$python" -I "$script_dir/neodesk_pack.py" "$command" "${args[@]}"
