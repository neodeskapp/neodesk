#!/usr/bin/env bash
# Prove the content pack for Wazuh 4.x on real Wazuh managers. CI's
# contrib job runs it; it runs the same way by hand (Docker, Go and git).
#
# 1. install.sh and this script pass shellcheck.
# 2. The pack package's tests pass, pack/ is what the generator writes
#    now, and the server binary's `wazuh pack export` writes the same files.
# 3. The catalogue's ledger of rule ids and its field table keep
#    everything main has: no offset moved or gone, no field retyped; and
#    the vector file has exactly the catalogue's vectors, so the proof
#    can't get shorter with the generator (cmd/wazuh-compare).
# 4. For each version in .github/test-wazuh/versions.txt, a manager from
#    Wazuh's image:
#    - install.sh installs the pack (every vector through logtest, then a
#      reload or a restart), wazuh-analysisd -t passes, every vector raises
#      its rule through logtest as a JSON line and in a syslog frame
#      (neodesk_pack.py), and every row's event raises its rule when the
#      manager reads it from a file and from its syslog receiver, with the
#      same decoded data both ways (deliver.py);
#    - a site's child rule in local_rules.xml on one of the pack's ids
#      loads (the pack's files load first), the install passes and names
#      it as an override, --uninstall refuses while it is there; a site
#      decoder with the pack's decoder as parent loads;
#    - a pack file edited by hand is refused and replaced with --force,
#      with a backup kept; a file with a pack name the pack didn't write is
#      refused and left as it was;
#    - install.sh --uninstall removes the pack. On the first version also
#      a pack exported with --base 101000, at the moved ids.
#
# A failed step doesn't stop the others; the script exits 1 at the end
# and lists what failed. WAZUH_VERSIONS="4.14.11" runs only the versions
# named.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
here="$PWD"
repo="$(cd ../.. && pwd)"
server="$repo/neodesk-server"
tmp="$(mktemp -d)"
run="wz-pack-$(basename "$tmp" | tr -dc '[:alnum:]' | tr '[:upper:]' '[:lower:]' | tail -c 7)"
moved_base=101000

containers=()
cleanup() {
    local c
    for c in "${containers[@]}"; do
        docker rm -f -v "$c" >/dev/null 2>&1 || true
    done
    rm -rf -- "$tmp"
}
trap cleanup EXIT

failures=()
fail() {
    failures+=("$1")
    echo "FAILED: $1"
}

if [ -n "${WAZUH_VERSIONS:-}" ]; then
    read -r -a versions <<<"$WAZUH_VERSIONS"
else
    mapfile -t versions < <(grep -Ev '^[[:space:]]*(#|$)' "$repo/.github/test-wazuh/versions.txt")
fi
[ "${#versions[@]}" -gt 0 ] || { echo "no Wazuh versions to check" >&2; exit 1; }

# The images are large: pull them while the other checks run
pulls=()
for v in "${versions[@]}"; do
    docker pull -q "wazuh/wazuh-manager:$v" >"$tmp/pull-$v.log" 2>&1 &
    pulls+=("$!")
done

echo "Checking install.sh and check.sh with shellcheck"
shellcheck_image=koalaman/shellcheck:v0.10.0
shellcheck_digest=sha256:2097951f02e735b613f4a34de20c40f937a6c8f18ecb170612c88c34517221fb
docker run --rm --name "$run-shellcheck" --network none --mount "type=bind,source=$here,target=/mnt,readonly" \
    "$shellcheck_image@$shellcheck_digest" /mnt/install.sh /mnt/check.sh || fail "shellcheck"

echo "Running the pack package's tests (pack/ is what the generator writes)"
(cd "$server" && go test -mod=readonly ./console/wazuh/pack -count=1) ||
    fail "the pack package's tests (pack/ differs from the generator? go test ./console/wazuh/pack -run TestPackIsCheckedIn -update)"

echo "Building the server to export the pack"
if (cd "$server" && go build -mod=readonly -o "$tmp/neodesk-server" .); then
    if ! "$tmp/neodesk-server" wazuh pack export --out "$tmp/default" >/dev/null || ! diff -r "$here/pack" "$tmp/default"; then
        fail "neodesk-server wazuh pack export writes other files than pack/"
    fi
    "$tmp/neodesk-server" wazuh pack export --base "$moved_base" --out "$tmp/moved" >/dev/null ||
        fail "neodesk-server wazuh pack export --base $moved_base"
else
    fail "building the server"
fi

echo "Comparing the ledger and the field table with main, and the vectors with the catalogue"
if git -C "$repo" fetch --quiet --no-tags --depth=1 origin main; then
    mkdir -p "$tmp/main"
    git -C "$repo" archive FETCH_HEAD neodesk-server/console/wazuh/catalogue | tar -x -C "$tmp/main"
    (cd "$server" && go run -mod=readonly ./cmd/wazuh-compare -main "$tmp/main/neodesk-server/console/wazuh/catalogue" \
        -vectors "$here/pack/neodesk_vectors.jsonl") ||
        fail "the ledger or the field table breaks what main has, or the vectors are not the catalogue's"
else
    fail "fetching main"
fi

# What runs in the manager before Wazuh starts: no vulnerability feed
# (gigabytes nothing here reads), a syslog receiver and a file the
# manager reads with log_format json, for deliver.py
mkdir -p "$tmp/scripts"
cat > "$tmp/scripts/10-neodesk-pack.sh" <<'EOF'
#!/bin/bash
set -e
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf
mkdir -p /var/lib/neodesk
touch /var/lib/neodesk/neodesk.json
cat >> /var/ossec/etc/ossec.conf <<'XML'
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>127.0.0.0/8</allowed-ips>
  </remote>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/neodesk/neodesk.json</location>
  </localfile>
</ossec_config>
XML
EOF
chmod 0755 "$tmp/scripts/10-neodesk-pack.sh"

py=/var/ossec/framework/python/bin/python3

# ready <container> <seconds>: analysisd, remoted and logcollector run and
# the logtest socket answers
ready() {
    local c="$1" end=$((SECONDS + $2))
    # wazuh-control status exits 1 while any daemon is off, also the ones
    # this setup never starts
    until docker exec "$c" sh -c 'test -S /var/ossec/queue/sockets/logtest || exit 1
            st="$(/var/ossec/bin/wazuh-control status || true)"
            for d in analysisd remoted logcollector; do echo "$st" | grep -q "wazuh-$d is running" || exit 1; done' \
            >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$end" ]; then
            docker logs --tail 80 "$c" 2>&1 || true
            return 1
        fi
        sleep 3
    done
}

rules=/var/ossec/etc/rules
decoders=/var/ossec/etc/decoders

# installed <container>: whether a file of the pack is on the manager
installed() {
    docker exec "$1" sh -c "test -e $rules/0011-neodesk_rules.xml || test -e $decoders/0011-neodesk_decoders.xml"
}

# put <container> <path> <text>: write a file in the manager as Wazuh's own
put() {
    printf '%s\n' "$3" | docker exec -i "$1" sh -c "cat > '$2' && chown wazuh:wazuh '$2' && chmod 0660 '$2'"
}

# install <container> <label> <args...>: run install.sh, keep its output in
# $out and return its status
out=""
install() {
    local c="$1" label="$2" status=0
    shift 2
    out="$(docker exec "$c" bash /neodesk/install.sh "$@" 2>&1)" || status=$?
    printf '%s\n' "$out" | sed "s/^/  [$label] /"
    return "$status"
}

site_rules='<group name="local,">
  <rule id="104211" level="12">
    <if_sid>117575</if_sid>
    <description>Site rule on the pack rule for role_changed</description>
  </rule>
  <rule id="104213" level="13">
    <if_sid>104211</if_sid>
    <description>Site rule on the site rule</description>
  </rule>
</group>'
site_decoder='<decoder name="site-neodesk-child">
  <parent>neodesk</parent>
  <prematch type="pcre2">site-marker-never-sent</prematch>
</decoder>'

first=yes
for i in "${!versions[@]}"; do
    v="${versions[$i]}"
    started=$SECONDS
    echo "Wazuh $v"
    if ! wait "${pulls[$i]}"; then
        cat "$tmp/pull-$v.log"
        fail "$v: pulling wazuh/wazuh-manager:$v"
        continue
    fi
    c="$run-${v//./-}"
    containers+=("$c")
    mounts=(--mount "type=bind,source=$tmp/scripts,target=/entrypoint-scripts,readonly"
        --mount "type=bind,source=$here,target=/neodesk,readonly")
    [ -d "$tmp/moved" ] && mounts+=(--mount "type=bind,source=$tmp/moved,target=/neodesk-moved,readonly")
    docker run -d --name "$c" "${mounts[@]}" "wazuh/wazuh-manager:$v" >/dev/null
    if ! ready "$c" 300; then
        fail "$v: the manager didn't start"
        continue
    fi
    echo "  manager up after $((SECONDS - started))s"

    # install.sh runs every vector through logtest and names each one that
    # fails; without the pack installed the steps below have nothing to check
    if ! install "$c" install --yes; then
        fail "$v: install.sh"
        docker rm -f -v "$c" >/dev/null 2>&1 || true
        continue
    fi
    ready "$c" 180 || fail "$v: the manager didn't come back after the install"
    docker exec "$c" sh -c '/var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -v INFO: || true; /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1' ||
        fail "$v: wazuh-analysisd -t"
    docker exec "$c" "$py" /neodesk/neodesk_pack.py logtest --vectors /neodesk/pack/neodesk_vectors.jsonl --quiet ||
        fail "$v: logtest"
    docker exec "$c" "$py" /neodesk/deliver.py --vectors /neodesk/pack/neodesk_vectors.jsonl \
        --file /var/lib/neodesk/neodesk.json --syslog 127.0.0.1:514 || fail "$v: delivery through the file and syslog"

    echo "  a site's own rules on the pack's ids"
    put "$c" "$rules/local_rules.xml" "$site_rules"
    if docker exec "$c" /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E '\(7617\)'; then
        fail "$v: Wazuh drops a site rule in local_rules.xml that hangs on the pack (the pack doesn't load first)"
    fi
    if install "$c" site --yes; then
        grep -q 'override \[json\] audit_action role_changed: your rule 104213 hangs on 117575' <<<"$out" ||
            fail "$v: the install didn't name the site's rule 104213 as an override"
    else
        fail "$v: install.sh with a site rule on the pack's ids"
    fi
    ready "$c" 180 || true
    put "$c" "$decoders/local_decoder.xml" "$site_decoder"
    docker exec "$c" /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1 ||
        fail "$v: a site decoder with the pack's decoder as parent doesn't load"
    docker exec "$c" rm -f "$decoders/local_decoder.xml"
    if install "$c" uninstall-with-site-rules --uninstall --yes; then
        fail "$v: --uninstall removed the pack while a site rule hangs on it"
    fi
    installed "$c" || fail "$v: --uninstall left the pack half removed while a site rule hangs on it"
    docker exec "$c" rm -f "$rules/local_rules.xml"

    echo "  files the pack didn't write"
    docker exec "$c" sh -c "echo '<!-- edited -->' >> $rules/0011-neodesk_rules.xml"
    if install "$c" edited --yes; then
        fail "$v: install.sh replaced a pack file edited by hand without --force"
    fi
    docker exec "$c" grep -q 'edited' "$rules/0011-neodesk_rules.xml" || fail "$v: the edited file changed without --force"
    install "$c" edited-force --yes --force || fail "$v: install.sh --force over an edited pack file"
    docker exec "$c" sh -c 'grep -lq edited /var/ossec/var/neodesk-pack/backup-*/0011-neodesk_rules.xml' ||
        fail "$v: no backup of the edited file kept"
    ready "$c" 180 || true
    install "$c" uninstall --uninstall --yes || fail "$v: install.sh --uninstall"
    ! installed "$c" || fail "$v: the pack's files are still there after --uninstall"
    ready "$c" 180 || true
    put "$c" "$rules/0011-neodesk_rules.xml" '<group name="site,"></group>'
    if install "$c" foreign --yes; then
        fail "$v: install.sh replaced a file with the pack's name that the pack didn't write"
    fi
    if install "$c" foreign-uninstall --uninstall --yes; then
        fail "$v: --uninstall removed a file with the pack's name that the pack didn't write"
    fi
    docker exec "$c" grep -q '<group name="site,"></group>' "$rules/0011-neodesk_rules.xml" ||
        fail "$v: the site's file with the pack's name was changed"
    docker exec "$c" rm -f "$rules/0011-neodesk_rules.xml"

    if [ "$first" = yes ] && [ -d "$tmp/moved" ]; then
        echo "  the pack at base $moved_base"
        install "$c" moved --pack /neodesk-moved --yes --restart || fail "$v: the pack exported with --base $moved_base"
        ready "$c" 180 || fail "$v: the manager didn't come back after a restart"
        docker exec "$c" "$py" /neodesk/neodesk_pack.py logtest --vectors /neodesk-moved/neodesk_vectors.jsonl \
            --base "$moved_base" --quiet || fail "$v: logtest at base $moved_base"
        install "$c" moved-uninstall --uninstall --yes || fail "$v: install.sh --uninstall at base $moved_base"
    fi
    first=no

    docker rm -f -v "$c" >/dev/null 2>&1 || true
    echo "  Wazuh $v took $((SECONDS - started))s"
done

if [ "${#failures[@]}" -gt 0 ]; then
    echo
    echo "The Wazuh pack check failed:"
    printf '  %s\n' "${failures[@]}"
    exit 1
fi
echo "The Wazuh pack passed on ${versions[*]}"
