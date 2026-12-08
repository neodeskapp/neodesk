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

pack="${WZ_DASH_PACK:-$here/../pack}"
rules=/var/ossec/etc/rules
lists=/var/ossec/etc/lists
for file in 0011-neodesk_rules.xml 0012-neodesk_correlation.xml; do
    docker cp "$pack/$file" "$manager:$rules/$file"
done
# The device rows take lines only from the device audit file, through
# the device decoder
docker cp "$pack/0005-neodesk_device_decoders.xml" "$manager:/var/ossec/etc/decoders/0005-neodesk_device_decoders.xml"
for file in neodesk-work-hours neodesk-critical-devices; do
    docker cp "$pack/$file" "$manager:$lists/$file"
done
docker exec -i "$manager" bash -s <<'MANAGER'
set -euo pipefail
chown wazuh:wazuh /var/ossec/etc/rules/00*-neodesk_*.xml /var/ossec/etc/decoders/00*-neodesk_*.xml /var/ossec/etc/lists/neodesk-*
chmod 0660 /var/ossec/etc/rules/00*-neodesk_*.xml /var/ossec/etc/decoders/00*-neodesk_*.xml /var/ossec/etc/lists/neodesk-*
sed -i '/<rule_dir>etc\/rules<\/rule_dir>/a\    <list>etc/lists/neodesk-work-hours</list>\n    <list>etc/lists/neodesk-critical-devices</list>' /var/ossec/etc/ossec.conf
echo 'vector-critical-device:Domain controller' >> /var/ossec/etc/lists/neodesk-critical-devices
mkdir -p /var/lib/neodesk
touch /var/lib/neodesk/dashboard-samples.jsonl
mkdir -p -m 0750 /var/lib/neodesk-audit
install -m 0640 /dev/null /var/lib/neodesk-audit/device-audit.json
cat >> /var/ossec/etc/ossec.conf <<'XML'
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/neodesk/dashboard-samples.jsonl</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/neodesk-audit/device-audit.json</location>
  </localfile>
</ossec_config>
XML
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-control restart
MANAGER

"${WZ_DASH_PYTHON:-python3}" "$here/check.py" "$manager" "$pack"
