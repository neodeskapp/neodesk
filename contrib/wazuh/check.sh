#!/usr/bin/env bash
# Prove the content pack for Wazuh 4.x on real Wazuh services. CI's
# contrib job runs it; it runs the same way by hand (Docker, Go, git and Python).
#
# 1. The installer and test scripts pass shellcheck.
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
#    - a site decoder that is a child of the pack's decoder stays loaded
#      for all of the above, and a line meant for it reaches it;
#    - a site's rules in local_rules.xml on one of the pack's ids load (the
#      pack's files load first), the install passes and names the site rule
#      as an override, --uninstall refuses while it is there; a site rule
#      that takes one of the pack's ids (warning 7612) stops the install;
#    - a pack file edited by hand, a file under a pack name the pack didn't
#      write and a pack file without a record are refused by install and
#      uninstall and stay as they were; a pack with another base than the
#      installed one is refused;
#    - packs with a manifest that has an unknown key or a key twice, lacks a
#      file, has a wrong hash, or a pack folder that is a link are refused;
#    - a restart that times out and a record that can't be saved put the
#      previous files and record back (faults injected through
#      NEODESK_PACK_TEST_FAULT);
#    - install.sh --uninstall removes the pack. On the first version also
#      a pack exported with --base 101000, at the moved ids.
# 5. The dashboards match the generator and pass dashboards/check.sh on
#    both versions, using the manager, indexer, dashboard and Chromium.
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

echo "Checking the pack and dashboard scripts with shellcheck"
shellcheck_image=koalaman/shellcheck:v0.10.0
shellcheck_digest=sha256:2097951f02e735b613f4a34de20c40f937a6c8f18ecb170612c88c34517221fb
docker run --rm --name "$run-shellcheck" --network none --mount "type=bind,source=$repo,target=/mnt,readonly" \
    "$shellcheck_image@$shellcheck_digest" /mnt/contrib/wazuh/{install,check}.sh \
    /mnt/contrib/wazuh/dashboards/{import,check}.sh /mnt/.github/test-wazuh/up.sh || fail "shellcheck"

echo "Running the installer's own tests"
python3 "$here/neodesk_pack.py" selftest || fail "neodesk_pack.py selftest"

echo "Running the pack package's tests (pack/ is what the generator writes)"
(cd "$server" && go test -mod=readonly ./console/wazuh/pack -count=1) ||
    fail "the pack package's tests (pack/ differs from the generator? go test ./console/wazuh/pack -run TestPackIsCheckedIn -update)"

echo "Checking the generated dashboard file"
(cd "$server" && go test -mod=readonly ./console/wazuh/dashboards -count=1) ||
    fail "the dashboards package's tests"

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
# Main's catalogue, without changing the repository this runs in: CI's
# checkout is a shallow throwaway, so a shallow fetch there is fine; on a
# developer's machine origin/main is read as it is, and without one main is
# fetched into a throwaway repository in the temp folder
main_ref=""
if [ "${GITHUB_ACTIONS:-}" = true ]; then
    git -C "$repo" fetch --quiet --no-tags --depth=1 origin main && main_ref=FETCH_HEAD && main_git=(git -C "$repo")
elif git -C "$repo" rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
    main_ref=refs/remotes/origin/main && main_git=(git -C "$repo")
else
    git init --quiet --bare "$tmp/main.git" &&
        git -C "$tmp/main.git" fetch --quiet --no-tags --depth=1 "$(git -C "$repo" remote get-url origin)" main &&
        main_ref=FETCH_HEAD && main_git=(git -C "$tmp/main.git")
fi
if [ -n "$main_ref" ]; then
    echo "  main's catalogue from $main_ref"
    mkdir -p "$tmp/main"
    "${main_git[@]}" archive "$main_ref" neodesk-server/console/wazuh/catalogue | tar -x -C "$tmp/main"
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
record=/var/ossec/var/neodesk-pack/installed.json

# installed <container>: whether a file of the pack is on the manager
installed() {
    docker exec "$1" sh -c "test -e $rules/0011-neodesk_rules.xml || test -e $decoders/0011-neodesk_decoders.xml"
}

# put <container> <path> <text>: write a file in the manager as Wazuh's own
put() {
    printf '%s\n' "$3" | docker exec -i "$1" sh -c "cat > '$2' && chown wazuh:wazuh '$2' && chmod 0660 '$2'"
}

# fingerprint <container>: the hashes of the pack's files and the record
fingerprint() {
    docker exec "$1" sh -c "sha256sum $rules/0011-neodesk_rules.xml $decoders/0011-neodesk_decoders.xml $record 2>&1" || true
}

# install <container> <label> <args...>: run install.sh, keep its output in
# $out and return its status. FAULT injects a fault into the run.
out=""
install() {
    local c="$1" label="$2" status=0
    shift 2
    out="$(docker exec -e NEODESK_PACK_TEST_FAULT="${FAULT:-}" "$c" bash /neodesk/install.sh "$@" 2>&1)" || status=$?
    printf '%s\n' "$out" | sed "s/^/  [$label] /"
    return "$status"
}

# refused <container> <what> <label> <args...>: install.sh must refuse and
# change nothing
refused() {
    local c="$1" label="$2" before
    shift 2
    before="$(fingerprint "$c")"
    if install "$c" "$@"; then
        fail "$v: $label was taken"
    fi
    [ "$(fingerprint "$c")" = "$before" ] || fail "$v: $label changed the pack's files or the record"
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
site_duplicate='<group name="local,">
  <rule id="117575" level="12">
    <if_sid>5716</if_sid>
    <description>Site rule that takes one of the pack ids</description>
  </rule>
</group>'
site_decoder='<decoder name="site-neodesk-child">
  <parent>neodesk</parent>
  <prematch type="pcre2">^site-marker </prematch>
  <regex type="pcre2">^site-marker (\S+)</regex>
  <order>site_value</order>
</decoder>'

# Packs the installer must refuse, and a variant of the pack that differs
# from it, all made from pack/ (on the host, mounted into the manager)
mkdir -p "$tmp/packs"
python3 - "$here/pack" "$tmp/packs" <<'PY'
import hashlib, json, os, shutil, sys
src, out = sys.argv[1:]
def make(name, change=None, raw=None):
    d = os.path.join(out, name)
    shutil.copytree(src, d)
    m = json.load(open(os.path.join(d, "manifest.json")))
    if change:
        change(d, m)
    text = json.dumps(m, indent=2)
    if raw:
        text = raw(text)
    open(os.path.join(d, "manifest.json"), "w").write(text)
def rehash(d, m):
    for f in m["files"]:
        data = open(os.path.join(d, f["name"]), "rb").read()
        f["sha256"], f["size"] = hashlib.sha256(data).hexdigest(), len(data)
def variant(d, m):
    p = os.path.join(d, "0011-neodesk_rules.xml")
    text = open(p).read()
    assert "NeoDesk: Role changed<" in text
    open(p, "w").write(text.replace("NeoDesk: Role changed<", "NeoDesk: Role changed (variant)<"))
    rehash(d, m)
make("variant", variant)
make("extra-key", lambda d, m: m.update(extra=True))
make("duplicate-key", raw=lambda t: t.replace('"name": ', '"name": "neodesk-wazuh-content-pack", "name": ', 1))
make("missing-file", lambda d, m: os.remove(os.path.join(d, "neodesk_vectors.jsonl")))
make("wrong-hash", lambda d, m: m["files"][1].update(sha256="0" * 64))
os.symlink("variant", os.path.join(out, "linked-folder"))
PY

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
        --mount "type=bind,source=$here,target=/neodesk,readonly"
        --mount "type=bind,source=$tmp/packs,target=/packs,readonly")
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

    # A site's own child of the pack's decoder, loaded for the checks of both
    # ways of arrival: it must not take NeoDesk's lines away from the pack's
    # JSON child. The install again loads it and runs the vectors with it.
    put "$c" "$decoders/local_decoder.xml" "$site_decoder"
    install "$c" with-site-decoder --yes || fail "$v: install.sh with a site child decoder loaded"
    ready "$c" 180 || true
    docker exec "$c" sh -c '/var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -v INFO: || true; /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1' ||
        fail "$v: wazuh-analysisd -t"
    docker exec "$c" "$py" /neodesk/neodesk_pack.py logtest --vectors /neodesk/pack/neodesk_vectors.jsonl --quiet ||
        fail "$v: logtest with a site child decoder loaded"
    docker exec "$c" "$py" /neodesk/deliver.py --vectors /neodesk/pack/neodesk_vectors.jsonl \
        --file /var/lib/neodesk/neodesk.json --syslog 127.0.0.1:514 || fail "$v: delivery through the file and syslog"
    # A line meant for the site's decoder reaches it, and none of the pack's rules
    docker exec "$c" "$py" -c '
import sys
sys.path.insert(0, "/neodesk")
import neodesk_pack as n
s = n.Session("/var/ossec/queue/sockets/logtest")
o = s.process("Dec  5 10:15:00 desk-01 neodesk: site-marker hello", "syslog", "198.51.100.10")
s.close()
rid = int(o.get("rule", {}).get("id", 0))
ok = o.get("data", {}).get("site_value") == "hello" and not 117000 <= rid < 118000
print("site decoder: %s (data %s, rule %s)" % ("reached" if ok else "NOT reached", o.get("data"), rid or "none"))
sys.exit(0 if ok else 1)' || fail "$v: a line for the site's child decoder didn't reach it"
    # Without the pack the site decoder has no parent; it goes before the
    # removals below
    docker exec "$c" rm -f "$decoders/local_decoder.xml"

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
    refused "$c" "--uninstall while a site rule hangs on the pack" uninstall-with-site-rules --uninstall --yes
    docker exec "$c" rm -f "$rules/local_rules.xml"

    echo "  packs the installer refuses"
    for bad in extra-key duplicate-key missing-file wrong-hash linked-folder; do
        refused "$c" "the pack with $bad" "$bad" --pack "/packs/$bad" --yes
    done
    if [ -d "$tmp/moved" ]; then
        refused "$c" "a pack with another base than the installed one" other-base --pack /neodesk-moved --yes
    fi

    echo "  faults after the first write"
    FAULT=restart-timeout refused "$c" "a restart that times out" restart-timeout --pack /packs/variant --yes --restart
    ready "$c" 180 || fail "$v: the manager didn't come back after the rollback's restart"
    FAULT=record-save refused "$c" "a record that can't be saved" record-save --pack /packs/variant --yes
    install "$c" variant --pack /packs/variant --yes || fail "$v: installing a changed pack over the installed one"
    ready "$c" 180 || true

    echo "  files the record doesn't confirm"
    docker exec "$c" sh -c "echo '<!-- edited -->' >> $rules/0011-neodesk_rules.xml"
    refused "$c" "an install over a pack file edited by hand" edited --yes
    refused "$c" "--uninstall of a pack file edited by hand" edited-uninstall --uninstall --yes
    docker exec "$c" sh -c "sed -i '\$d' $rules/0011-neodesk_rules.xml"
    docker exec "$c" mv "$record" /tmp/record.json
    refused "$c" "an install without a record" no-record --yes
    docker exec "$c" mv /tmp/record.json "$record"
    install "$c" uninstall --uninstall --yes || fail "$v: install.sh --uninstall"
    ! installed "$c" || fail "$v: the pack's files are still there after --uninstall"
    ready "$c" 180 || true
    put "$c" "$rules/local_rules.xml" "$site_duplicate"
    refused "$c" "an install while a site rule takes one of the pack's ids" duplicate-id --yes
    grep -q '(7612)' <<<"$out" || fail "$v: the refusal of a duplicate id doesn't name warning 7612"
    docker exec "$c" rm -f "$rules/local_rules.xml"
    put "$c" "$rules/0011-neodesk_rules.xml" '<group name="site,"></group>'
    refused "$c" "an install over a file the pack didn't write" foreign --yes
    refused "$c" "--uninstall of a file the pack didn't write" foreign-uninstall --uninstall --yes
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

echo "Installing Playwright and headless Chromium for both dashboard checks"
export WZ_DASH_PYTHON="$tmp/dashboard-browser/bin/python"
if python3 -m venv "$tmp/dashboard-browser" &&
    "$WZ_DASH_PYTHON" -m pip install --quiet 'playwright==1.64.1' &&
    "$WZ_DASH_PYTHON" -m playwright install --only-shell chromium; then
    for v in "${versions[@]}"; do
        bash "$here/dashboards/check.sh" "$v" || fail "$v: dashboards"
    done
else
    fail "installing Playwright and headless Chromium"
fi

if [ "${#failures[@]}" -gt 0 ]; then
    echo
    echo "The Wazuh pack check failed:"
    printf '  %s\n' "${failures[@]}"
    exit 1
fi
echo "The Wazuh pack passed on ${versions[*]}"
