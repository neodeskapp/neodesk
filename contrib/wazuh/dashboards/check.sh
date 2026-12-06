#!/usr/bin/env bash
# Run the dashboard checks on one Wazuh release. The contrib check calls
# this once per version in .github/test-wazuh/versions.txt. For a standalone
# run use Python with Playwright and its headless Chromium already installed.
set -euo pipefail

version="${1:?Wazuh version}"
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
up="$here/../../../.github/test-wazuh/up.sh"
tmp="$(mktemp -d)"
export WZ_PREFIX="wz-dash-${tmp##*.}"
# Pick a network other than the one the manager/indexer-only tests use.
export WZ_SUBNET="${WZ_DASH_SUBNET:-10.213.7.0/24}"
manager="$WZ_PREFIX-manager"
began=$SECONDS

cleanup() {
    local rc=$?
    if ((rc != 0)); then
        bash "$up" logs >&2
    fi
    bash "$up" stop "$tmp/stack"
    rm -rf -- "$tmp"
    echo "  dashboard check on Wazuh $version took $((SECONDS - began))s (exit $rc)"
}
trap cleanup EXIT

echo "Checking dashboards on Wazuh $version"
bash "$up" start "$version" "$tmp/stack" --dashboard
set -a
# shellcheck source=/dev/null
source "$tmp/stack/env"
set +a

rules=/var/ossec/etc/rules/0011-neodesk_rules.xml
docker cp "$here/../pack/0011-neodesk_rules.xml" "$manager:$rules"
docker exec -i "$manager" bash -s -- "$rules" <<'MANAGER'
set -euo pipefail
chown wazuh:wazuh "$1"
chmod 0660 "$1"
mkdir -p /var/lib/neodesk
touch /var/lib/neodesk/dashboard-samples.jsonl
cat >> /var/ossec/etc/ossec.conf <<'XML'
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/neodesk/dashboard-samples.jsonl</location>
  </localfile>
</ossec_config>
XML
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-control restart
MANAGER

"${WZ_DASH_PYTHON:-python3}" "$here/check.py" "$manager"
