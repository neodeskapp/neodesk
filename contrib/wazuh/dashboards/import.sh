#!/usr/bin/env bash
# Import or remove NeoDesk's saved objects in one dashboard tenant.
set +x
set -euo pipefail

usage() {
    cat <<'HELP'
Usage: import.sh --url URL --user USER [--password-file FILE] [--tenant TENANT]
                 [--cacert FILE] [--allow-http] [--link-format | --remove]

Reads one password line from stdin by default. Import replaces the saved
objects with the same IDs in the selected tenant. --link-format also sets
the NeoDesk link formatter on the existing alerts index pattern.
HELP
}

die() { echo "import.sh: $*" >&2; exit 1; }

url="" user="" password_file="" tenant="" cacert=""
allow_http=false remove=false link_format=false
while (($#)); do
    case "$1" in
        --url|--user|--password-file|--tenant|--cacert)
            (($# >= 2)) || die "$1 needs a value"
            case "$1" in
                --url) url="${2%/}" ;;
                --user) user="$2" ;;
                --password-file) password_file="$2" ;;
                --tenant) tenant="$2" ;;
                --cacert) cacert="$2" ;;
            esac
            shift ;;
        --allow-http) allow_http=true ;;
        --remove) remove=true ;;
        --link-format) link_format=true ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
    shift
done

case "$url" in
    https://?*) ;;
    http://?*) "$allow_http" || die "use HTTPS or explicitly pass --allow-http" ;;
    *) die "--url needs a dashboard address (https://...)" ;;
esac
[[ -n "$user" && "$user" != *:* ]] || die "--user needs a login name without a colon"
[[ "$tenant" != *$'\r'* && "$tenant" != *$'\n'* ]] || die "invalid tenant header"
if "$remove" && "$link_format"; then
    die "--link-format cannot be used with --remove"
fi

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ndjson="$here/neodesk-dashboards.ndjson"
python=python3
if ! command -v "$python" >/dev/null; then
    python=/var/ossec/framework/python/bin/python3
fi
[[ -x "$(command -v "$python")" ]] || die "Python 3 could not be found"
helper="$here/saved_objects.py"
ids="$("$python" "$helper" inventory "$ndjson")"

password=""
if [[ -n "$password_file" ]]; then
    IFS= read -r password 2>/dev/null < "$password_file" || [[ -n "$password" ]] ||
        die "could not read password file: $password_file"
elif [[ -t 0 ]]; then
    IFS= read -rs -p "Dashboard password: " password
    printf '\n' >&2
else
    IFS= read -r password || [[ -n "$password" ]] || die "could not read password"
fi
[[ -n "$password" ]] || die "empty password"
credentials="$user:$password"
unset password
[[ "$credentials" != *$'\r'* && "$credentials" != *$'\n'* ]] || die "invalid credentials"
credentials="${credentials//\\/\\\\}"
credentials="${credentials//\"/\\\"}"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
response="$tmp/response"
curl_options=(--silent --show-error --connect-timeout 10 --max-time 120
    --globoff --basic --header 'osd-xsrf: true' --output "$response" --write-out '%{http_code}')
[[ -z "$tenant" ]] || curl_options+=(--header "securitytenant: $tenant")
[[ -z "$cacert" ]] || curl_options+=(--cacert "$cacert")

request() {
    local method="$1" path="$2"
    shift 2
    # Feed curl its credentials through stdin. They never enter its argv.
    if ! status="$(printf 'user = "%s"\n' "$credentials" | curl --disable --config - \
        "${curl_options[@]}" --request "$method" "$url$path" "$@")"; then
        echo "import.sh: $method $path failed" >&2
        return 1
    fi
}

successful() {
    [[ "$status" == 2?? ]] || die "HTTP $status from the dashboard: $(cat "$response")"
}

if "$remove"; then
    failed=0
    while IFS= read -r object; do
        if ! request DELETE "/api/saved_objects/$object"; then
            echo "Could not confirm removal of $object" >&2
            failed=1
            continue
        fi
        case "$status" in
            2??) echo "Removed $object" ;;
            404) echo "Already absent $object" ;;
            *) echo "Could not remove $object (HTTP $status): $(cat "$response")" >&2; failed=1 ;;
        esac
    done < <(printf '%s\n' "$ids"; cat <<'LEGACY'
search/neodesk-latest-events
search/neodesk-latest-sessions
search/neodesk-latest-session-refusals
search/neodesk-latest-session-transfers
search/neodesk-latest-session-alarms
search/neodesk-account-role-changes
search/neodesk-high-level-audit
search/neodesk-access-changes
search/neodesk-latest-failed-fleet-runs
search/neodesk-security-relay-node-reports
search/neodesk-security-device-token-refusals
search/neodesk-security-waiting-join-requests
search/neodesk-security-suppression-summaries
LEGACY
    )
    exit "$failed"
fi

index_path='/api/saved_objects/index-pattern/wazuh-alerts-%2A'
request GET "$index_path"
if [[ "$status" == 404 ]]; then
    die 'missing index pattern with ID wazuh-alerts-*. Open the Wazuh home page in the target tenant and run its health check to create the default pattern. A pattern created in the UI with the same title can have a different ID.'
fi
successful

request POST '/api/saved_objects/_import?overwrite=true' --form "file=@$ndjson;type=application/ndjson"
successful
"$python" "$helper" imported "$ndjson" "$response"

if "$link_format"; then
    request GET "$index_path"
    successful
    "$python" "$helper" link-format "$response" > "$tmp/link-format"
    request PUT "$index_path" --header 'Content-Type: application/json' --data-binary "@$tmp/link-format"
    successful
    echo "Set Url format on data.neodesk.link in wazuh-alerts-*"
fi
