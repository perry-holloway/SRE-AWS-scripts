#!/usr/bin/env bash
set -u

URL="${1:-${HEALTHCHECK_URL:-}}"
MAX_MS="${MAX_RESPONSE_MS:-1000}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-5}"
EXPECTED_STATUS="${EXPECTED_STATUS:-200}"
REQUIRED_TEXT="${REQUIRED_TEXT:-}"

usage() {
  cat <<'EOF'
Usage:
  ./service_health_check.sh URL

Environment thresholds:
  MAX_RESPONSE_MS=1000       Alert if response time is above this many ms.
  TIMEOUT_SECONDS=5          Alert if the request takes longer than this.
  EXPECTED_STATUS=200        Alert if the HTTP status differs from this value.
  REQUIRED_TEXT=healthy      Optional text that must appear in the response body.

Examples:
  ./service_health_check.sh https://example.com/health
  MAX_RESPONSE_MS=250 EXPECTED_STATUS=204 ./service_health_check.sh https://api.example.com/healthz
EOF
}

if [[ -z "$URL" || "$URL" == "-h" || "$URL" == "--help" ]]; then
  usage
  exit 2
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "ALERT: curl is not installed or not on PATH" >&2
  exit 2
fi

tmp_body="$(mktemp)"
trap 'rm -f "$tmp_body"' EXIT

curl_output="$(
  curl \
    --silent \
    --show-error \
    --location \
    --max-time "$TIMEOUT_SECONDS" \
    --output "$tmp_body" \
    --write-out '%{http_code} %{time_total}' \
    "$URL" 2>&1
)"
curl_exit=$?

if [[ $curl_exit -ne 0 ]]; then
  echo "ALERT: health check failed for $URL: $curl_output" >&2
  exit 1
fi

status_code="$(awk '{print $1}' <<<"$curl_output")"
time_total="$(awk '{print $2}' <<<"$curl_output")"
response_ms="$(awk -v seconds="$time_total" 'BEGIN { printf "%.0f", seconds * 1000 }')"

alerts=()

if [[ "$status_code" != "$EXPECTED_STATUS" ]]; then
  alerts+=("status=$status_code expected=$EXPECTED_STATUS")
fi

if (( response_ms > MAX_MS )); then
  alerts+=("response_ms=$response_ms threshold_ms=$MAX_MS")
fi

if [[ -n "$REQUIRED_TEXT" ]] && ! grep -Fq "$REQUIRED_TEXT" "$tmp_body"; then
  alerts+=("required_text_not_found=$REQUIRED_TEXT")
fi

if (( ${#alerts[@]} > 0 )); then
  echo "ALERT: $URL unhealthy: ${alerts[*]}" >&2
  exit 1
fi

echo "OK: $URL status=$status_code response_ms=$response_ms"
exit 0
