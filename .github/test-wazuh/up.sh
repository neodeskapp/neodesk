#!/usr/bin/env bash
# Start a Wazuh manager and indexer of one version from Wazuh's official
# images, single node, for the Wazuh tests: CI runs it once per line of
# versions.txt, and it runs the same way on a developer's machine.
#
#   up.sh start <version> <dir>   start both, wait until the API takes a
#                                 sign-in and the alerts index exists, and
#                                 write <dir>/env for the Go test
#   up.sh stop <dir>              remove the containers, the network and <dir>
#   up.sh logs <dir>              print the containers' logs
#
# Everything is throwaway: a root CA and the certificates of the manager,
# the API and the indexer are made here with openssl, and the passwords of
# the API's admin (wazuh-wui) and the indexer's admin are random per run.
# They are in <dir>/env and <dir>/certs only.
#
# The containers get fixed addresses on a network of their own (WZ_SUBNET,
# 10.213.0.0/24 by default), and the certificates name those addresses: the
# test connects to them as NeoDesk connects to a Wazuh server on the LAN,
# through the integrations' address guard, with the root CA as the
# connection's CA certificates. WZ_PREFIX (wz-conn) names the containers
# and the network, so two runs on one machine don't meet.
#
# The dashboard joins in phase 2 of the Wazuh build: its container goes
# after the manager's below, with its own certificate from the same CA.
set -euo pipefail

cmd="${1:?start, stop or logs}"
prefix="${WZ_PREFIX:-wz-conn}"
subnet="${WZ_SUBNET:-10.213.0.0/24}"
net_base="${subnet%.*}"
manager_ip="$net_base.10"
indexer_ip="$net_base.11"
network="$prefix-net"
manager="$prefix-manager"
indexer="$prefix-indexer"

logs() {
    for c in "$indexer" "$manager"; do
        echo "=== $c"
        docker logs --tail 200 "$c" 2>&1 || true
    done
}

# stop removes the containers, their volumes and the network, and <dir>
# when up.sh made it (its marker is the first file written), also after a
# start that failed half way.
stop() {
    local dir="$1"
    docker rm -f -v "$manager" "$indexer" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    if [ -n "$dir" ] && [ -f "$dir/.wz-up" ]; then
        rm -rf "$dir"
    fi
}

# password prints a random password Wazuh's API takes: 8 to 64
# characters with upper and lower case, a digit and a symbol.
password() {
    printf '%s%s' "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-24)" 'Aa1.'
}

# cert <name> <subject> <subjectAltName>: a key and a certificate signed
# by the run's root CA, the key in PKCS#8 as OpenSearch wants it.
cert() {
    local name="$1" subject="$2" san="$3"
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$certs/$name-key.pem" 2>/dev/null
    openssl req -new -key "$certs/$name-key.pem" -subj "$subject" -out "$certs/$name.csr"
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\n%s\n' \
        "${san:+subjectAltName=$san}" > "$certs/$name.ext"
    openssl x509 -req -in "$certs/$name.csr" -CA "$certs/root-ca.pem" -CAkey "$certs/root-ca-key.pem" -CAcreateserial \
        -days 7 -sha256 -extfile "$certs/$name.ext" -out "$certs/$name.pem" 2>/dev/null
    rm -f "$certs/$name.csr" "$certs/$name.ext"
}

wait_for() {
    local what="$1" seconds="$2"
    shift 2
    local end=$((SECONDS + seconds))
    until "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$end" ]; then
            echo "up.sh: $what not ready after ${seconds}s" >&2
            logs >&2
            return 1
        fi
        sleep 5
    done
    echo "up.sh: $what ready after $((SECONDS - start))s"
}

start() {
    local version="$1" dir="$2"
    start=$SECONDS
    stop "$dir"
    # Keys and passwords: nobody else on the machine reads the folder. The
    # files the containers read stay readable inside it, as the
    # containers' own users need.
    umask 077
    install -d -m 0700 "$dir"
    : > "$dir/.wz-up"
    dir="$(cd "$dir" && pwd)"
    certs="$dir/certs"
    install -d -m 0700 "$certs"
    install -d -m 0755 "$dir/scripts"

    # The indexer's admin and node subjects, as opensearch.yml below names them
    openssl req -x509 -new -newkey rsa:2048 -nodes -keyout "$certs/root-ca-key.pem" -out "$certs/root-ca.pem" \
        -days 7 -sha256 -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=NeoDesk Wazuh test root" 2>/dev/null
    cert admin "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=admin" ""
    cert indexer "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=wazuh.indexer" "DNS:wazuh.indexer,IP:$indexer_ip"
    cert manager "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=wazuh.manager" "DNS:wazuh.manager,IP:$manager_ip"
    # The containers read the files as their own users
    chmod 0644 "$certs"/*.pem

    local api_password indexer_password
    api_password="$(password)"
    indexer_password="$(password)"

    # The indexer's users: only the admin, with the run's password
    local hash
    hash="$(docker run --rm -e JAVA_HOME=/usr/share/wazuh-indexer/jdk -e WZ_PASSWORD="$indexer_password" \
        --entrypoint /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh "wazuh/wazuh-indexer:$version" \
        -env WZ_PASSWORD | tail -n1)"
    cat > "$dir/internal_users.yml" <<EOF
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$hash"
  reserved: true
  backend_roles:
  - "admin"
  description: "Admin of the test run"
EOF
    chmod 0644 "$dir/internal_users.yml"

    # The image's settings folder: config/ in 4.14, the install folder itself
    # in 4.10
    local conf
    conf="$(docker run --rm --entrypoint sh "wazuh/wazuh-indexer:$version" -c \
        'if [ -f /usr/share/wazuh-indexer/config/opensearch.yml ]; then echo /usr/share/wazuh-indexer/config; else echo /usr/share/wazuh-indexer; fi')"
    cat > "$dir/opensearch.yml" <<YML
network.host: "0.0.0.0"
node.name: "wazuh.indexer"
cluster.name: "wazuh-cluster"
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
compatibility.override_main_response_version: true
plugins.security.ssl.http.pemcert_filepath: $conf/certs/indexer.pem
plugins.security.ssl.http.pemkey_filepath: $conf/certs/indexer-key.pem
plugins.security.ssl.http.pemtrustedcas_filepath: $conf/certs/root-ca.pem
plugins.security.ssl.transport.pemcert_filepath: $conf/certs/indexer.pem
plugins.security.ssl.transport.pemkey_filepath: $conf/certs/indexer-key.pem
plugins.security.ssl.transport.pemtrustedcas_filepath: $conf/certs/root-ca.pem
plugins.security.ssl.http.enabled: true
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.transport.resolve_hostname: false
plugins.security.authcz.admin_dn:
- "CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.nodes_dn:
- "CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US"
plugins.security.restapi.roles_enabled:
- "all_access"
- "security_rest_api_access"
plugins.security.system_indices.enabled: true
plugins.security.allow_default_init_securityindex: true
cluster.routing.allocation.disk.threshold_enabled: false
YML
    chmod 0644 "$dir/opensearch.yml"

    docker network create --subnet "$subnet" "$network" >/dev/null

    docker run -d --name "$indexer" --hostname wazuh.indexer --network "$network" --ip "$indexer_ip" \
        --network-alias wazuh.indexer -e OPENSEARCH_JAVA_OPTS="-Xms1g -Xmx1g" \
        --ulimit memlock=-1:-1 --ulimit nofile=65536:65536 \
        -v "$certs/root-ca.pem:$conf/certs/root-ca.pem:ro" \
        -v "$certs/indexer.pem:$conf/certs/indexer.pem:ro" \
        -v "$certs/indexer-key.pem:$conf/certs/indexer-key.pem:ro" \
        -v "$certs/admin.pem:$conf/certs/admin.pem:ro" \
        -v "$certs/admin-key.pem:$conf/certs/admin-key.pem:ro" \
        -v "$dir/internal_users.yml:$conf/opensearch-security/internal_users.yml:ro" \
        -v "$dir/opensearch.yml:$conf/opensearch.yml:ro" \
        "wazuh/wazuh-indexer:$version" >/dev/null

    # The security index comes from the files at the first start;
    # securityadmin.sh writes them again for an image that leaves it to the tool
    wait_for "indexer port" 300 curl -s --cacert "$certs/root-ca.pem" -o /dev/null "https://$indexer_ip:9200/"
    docker exec -e JAVA_HOME=/usr/share/wazuh-indexer/jdk "$indexer" bash \
        /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
        -cd "$conf/opensearch-security/" -nhnv -cacert "$conf/certs/root-ca.pem" \
        -cert "$conf/certs/admin.pem" -key "$conf/certs/admin-key.pem" -p 9200 -icl >/dev/null
    wait_for "indexer sign-in" 120 curl -sf --cacert "$certs/root-ca.pem" -u "admin:$indexer_password" \
        "https://$indexer_ip:9200/_cluster/health"
    # A full disk on the machine must not turn the indices read-only halfway
    # through a test
    curl -sf --cacert "$certs/root-ca.pem" -u "admin:$indexer_password" -X PUT -H 'Content-Type: application/json' \
        -d '{"persistent":{"cluster.routing.allocation.disk.threshold_enabled":false}}' \
        "https://$indexer_ip:9200/_cluster/settings" >/dev/null

    # The manager: its indexer and its API's certificate. The script runs in
    # the container before Wazuh starts.
    cat > "$dir/scripts/10-neodesk-test.sh" <<'EOF'
#!/bin/bash
set -e
sed -i 's|<host>https://0.0.0.0:9200</host>|<host>https://wazuh.indexer:9200</host>|' /var/ossec/etc/ossec.conf
# The vulnerability feed is several gigabytes; nothing here reads it
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf
sed -i 's|/etc/filebeat/certs/root-ca.pem|/etc/ssl/neodesk/root-ca.pem|; s|/etc/filebeat/certs/filebeat.pem|/etc/ssl/neodesk/manager.pem|; s|/etc/filebeat/certs/filebeat-key.pem|/etc/ssl/neodesk/manager-key.pem|' /var/ossec/etc/ossec.conf
install -o wazuh -g wazuh -m 0400 /etc/ssl/neodesk/manager.pem /var/ossec/api/configuration/ssl/server.crt
install -o wazuh -g wazuh -m 0400 /etc/ssl/neodesk/manager-key.pem /var/ossec/api/configuration/ssl/server.key
EOF
    {
        echo "INDEXER_URL=https://wazuh.indexer:9200"
        echo "INDEXER_USERNAME=admin"
        echo "INDEXER_PASSWORD=$indexer_password"
        echo "FILEBEAT_SSL_VERIFICATION_MODE=full"
        echo "SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/neodesk/root-ca.pem"
        echo "SSL_CERTIFICATE=/etc/ssl/neodesk/manager.pem"
        echo "SSL_KEY=/etc/ssl/neodesk/manager-key.pem"
        echo "API_USERNAME=wazuh-wui"
        echo "API_PASSWORD=$api_password"
    } > "$dir/manager.env"
    chmod 0600 "$dir/manager.env"
    docker run -d --name "$manager" --hostname wazuh.manager --network "$network" --ip "$manager_ip" \
        --network-alias wazuh.manager --env-file "$dir/manager.env" \
        -v "$certs/root-ca.pem:/etc/ssl/neodesk/root-ca.pem:ro" \
        -v "$certs/manager.pem:/etc/ssl/neodesk/manager.pem:ro" \
        -v "$certs/manager-key.pem:/etc/ssl/neodesk/manager-key.pem:ro" \
        -v "$dir/scripts:/entrypoint-scripts:ro" \
        "wazuh/wazuh-manager:$version" >/dev/null

    wait_for "manager API" 420 curl -sf --cacert "$certs/root-ca.pem" -u "wazuh-wui:$api_password" -X POST \
        "https://$manager_ip:55000/security/user/authenticate"
    # The manager's own alerts reach the indexer through Filebeat: the
    # alerts index exists from then on
    wait_for "alerts index" 420 sh -c "curl -sf --cacert '$certs/root-ca.pem' -u 'admin:$indexer_password' \
        'https://$indexer_ip:9200/_cat/indices/wazuh-alerts-*' | grep -q wazuh-alerts"

    {
        echo "WAZUH_VERSION=$version"
        echo "WAZUH_API_URL=https://$manager_ip:55000"
        echo "WAZUH_INDEXER_URL=https://$indexer_ip:9200"
        echo "WAZUH_CA_FILE=$certs/root-ca.pem"
        echo "WAZUH_API_ADMIN_USER=wazuh-wui"
        echo "WAZUH_API_ADMIN_PASSWORD=$api_password"
        echo "WAZUH_INDEXER_ADMIN_USER=admin"
        echo "WAZUH_INDEXER_ADMIN_PASSWORD=$indexer_password"
    } > "$dir/env"
    chmod 0600 "$dir/env"
    echo "up.sh: Wazuh $version is up; settings in $dir/env"
}

case "$cmd" in
    start) start "${2:?version}" "${3:?dir}" ;;
    stop) stop "${2:-}" ;;
    logs) logs ;;
    *) echo "up.sh: start, stop or logs" >&2; exit 2 ;;
esac
