#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

# Install a private copy if the pinned Compose version is not available.
compose_version=2.40.3
compose=(docker compose)
installed="$(docker compose version --short 2>/dev/null || true)"
if [[ "${installed#v}" != "$compose_version" && "${installed#v}" != "$compose_version"+* ]]; then
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64)
            asset=docker-compose-linux-x86_64
            checksum=dba9d98e1ba5bfe11d88c99b9bd32fc4a0624a30fafe68eea34d61a3e42fd372
            ;;
        Linux/aarch64)
            asset=docker-compose-linux-aarch64
            checksum=d26373b19e89160546d15407516cc59f453030d9bc5b43ba7faf16f7b4980137
            ;;
        *) echo "Install Docker Compose v$compose_version to run the check on this platform." >&2; exit 1 ;;
    esac
    plugin="$tmp/docker/cli-plugins/docker-compose"
    mkdir -p -- "$(dirname -- "$plugin")"
    curl -fsSL --retry 3 "https://github.com/docker/compose/releases/download/v$compose_version/$asset" -o "$plugin"
    printf '%s  %s\n' "$checksum" "$plugin" | sha256sum -c -
    chmod +x "$plugin"
    compose=(docker --config "$tmp/docker" compose)
fi

echo "Checking Docker Compose"
METRICS_TOKEN=validation-token GRAFANA_ADMIN_PASSWORD=validation-password \
    "${compose[@]}" --env-file .env.example -f docker-compose.yml config --format json > "$tmp/compose.json"

# promtool comes from the image the Compose file ships. A new tag there
# fails here until this pin follows it.
prometheus_image=prom/prometheus:v3.16.0
prometheus_digest=sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06
shipped="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["services"]["prometheus"]["image"])' "$tmp/compose.json")"
if [[ "$shipped" != "$prometheus_image" ]]; then
    echo "docker-compose.yml ships $shipped, check.sh checks with $prometheus_image: update the pin in check.sh" >&2
    exit 1
fi

# The Compose secret, with a placeholder value
printf '%s\n' validation-token > "$tmp/metrics_token"
chmod 644 "$tmp/metrics_token"
docker run --rm --name "neodesk-contrib-monitoring-${tmp##*.}" --network none \
    --mount "type=bind,source=$PWD/prometheus,target=/etc/prometheus,readonly" \
    --mount "type=bind,source=$tmp/metrics_token,target=/run/secrets/metrics_token,readonly" \
    --workdir /etc/prometheus --entrypoint /bin/sh \
    "$prometheus_image@$prometheus_digest" -ec '
        for file in ./*.yml ./*.yaml; do
            [ -f "$file" ] || continue
            case "$file" in
                ./prometheus.yml|*.test.yml|*.test.yaml) continue ;;
            esac
            promtool check rules --lint-fatal "$file"
        done
        promtool check config --lint-fatal prometheus.yml
        for file in ./*.test.yml ./*.test.yaml; do
            [ -f "$file" ] || continue
            promtool test rules "$file"
        done
    '

echo "Collecting metric names from NeoDesk"
(
    cd ../../neodesk-server
    NEODESK_MONITORING_METRICS_FILE="$tmp/metrics.prom" \
        go test -mod=readonly ./console -run '^TestWriteMonitoringMetricSamples$' -count=1
)

python3 -m venv "$tmp/venv"
"$tmp/venv/bin/python" -m pip --disable-pip-version-check --quiet install \
    PyYAML==6.0.4 promql-parser==0.12.0
"$tmp/venv/bin/python" check_grafana.py "$tmp/compose.json" "$tmp/metrics.prom"
