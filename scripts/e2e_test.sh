#!/usr/bin/env bash
set -euo pipefail

echo "====================================="
echo "Running PostQ-Tunnel E2E Protocol Test"
echo "====================================="

export QTUN_DOMAIN=""
TEST_TOKEN="e2e-secret-token-$(date +%s)"
TEST_DIR="$(mktemp -d)"

HTTP_PORT=18080
PQC_PORT=14443
METRICS_PORT=19090
BACKEND_PORT=18081

AGENT_PID=""
AGENT_AUTH_PID=""
AGENT_WL_PID=""
SERVER_PID=""
HTTP_PID=""

cleanup() {
    echo "Cleaning up processes..."
    for pid in "$AGENT_PID" "$AGENT_AUTH_PID" "$AGENT_WL_PID" "$SERVER_PID" "$HTTP_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

curl_local() {
    curl --noproxy '*' "$@"
}

wait_for_url() {
    local url="$1"
    local attempts="${2:-30}"
    for ((i = 1; i <= attempts; i++)); do
        if curl_local -s -f "$url" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    echo "❌ Timed out waiting for $url"
    return 1
}

echo "[1/7] Building binaries..."
mkdir -p bin
go build -o bin/qtunnel ./cmd/server/main.go
go build -o bin/qtun ./cmd/qtun/main.go

echo "[2/7] Starting dummy backend service on port ${BACKEND_PORT}..."
echo "E2E_SUCCESS_PAYLOAD" > "${TEST_DIR}/index.html"
python3 -m http.server "$BACKEND_PORT" -b 127.0.0.1 -d "$TEST_DIR" >/dev/null 2>&1 &
HTTP_PID=$!
wait_for_url "http://127.0.0.1:${BACKEND_PORT}/"

echo "[3/7] Starting Edge Server (qtunnel) with token auth..."
QTUN_TOKEN="$TEST_TOKEN" ./bin/qtunnel \
    -http-addr "127.0.0.1:${HTTP_PORT}" \
    -pqc-addr "127.0.0.1:${PQC_PORT}" \
    -metrics-addr "127.0.0.1:${METRICS_PORT}" &
SERVER_PID=$!
wait_for_url "http://127.0.0.1:${METRICS_PORT}/readyz"

# Verify -healthcheck CLI probe works against the live server
./bin/qtunnel -healthcheck -metrics-addr "127.0.0.1:${METRICS_PORT}"

echo "[4/7] Verifying unauthorized agent rejection..."
if ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub badtok -local "127.0.0.1:${BACKEND_PORT}" -token "wrong-token" -insecure >/dev/null 2>&1; then
    echo "❌ Agent with invalid token was unexpectedly accepted!"
    exit 1
fi

echo "[5/7] Starting authenticated agents (plain, basic-auth, ip-whitelist)..."
QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub e2e -local "127.0.0.1:${BACKEND_PORT}" -insecure &
AGENT_PID=$!

QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub authed -local "127.0.0.1:${BACKEND_PORT}" -auth "alice:s3cr3t" -insecure &
AGENT_AUTH_PID=$!

QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub locked -local "127.0.0.1:${BACKEND_PORT}" -allow-ip "198.51.100.0/24" -insecure &
AGENT_WL_PID=$!

# Wait until all 3 tunnels are mounted
for ((i = 1; i <= 30; i++)); do
    if curl_local -s "http://127.0.0.1:${METRICS_PORT}/metrics" | grep -q "^qtun_active_tunnels 3$"; then
        break
    fi
    sleep 0.2
done

echo "[6/7] Verifying HTTP routing, Basic Auth, and IP Whitelist (including XFF spoofing defense)..."
RESPONSE=$(curl_local -s -f -H "Host: e2e.localhost" "http://127.0.0.1:${HTTP_PORT}/")
echo "$RESPONSE" | grep -q "E2E_SUCCESS_PAYLOAD"

# Basic Auth: no creds -> 401, wrong creds -> 401, valid creds -> 200
CODE_NO_AUTH=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_NO_AUTH" = "401" ]

CODE_BAD_AUTH=$(curl_local -s -o /dev/null -w "%{http_code}" -u "alice:wrong" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_BAD_AUTH" = "401" ]

AUTH_BODY=$(curl_local -s -f -u "alice:s3cr3t" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
echo "$AUTH_BODY" | grep -q "E2E_SUCCESS_PAYLOAD"

# IP Whitelist: 127.0.0.1 is not in 198.51.100.0/24 -> 403, even with spoofed X-Forwarded-For!
CODE_WL_SPOOF=$(curl_local -s -o /dev/null -w "%{http_code}" \
    -H "Host: locked.localhost" \
    -H "X-Forwarded-For: 198.51.100.42" \
    "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_WL_SPOOF" = "403" ]

# Unknown subdomain -> 404
CODE_UNKNOWN=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: missing.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_UNKNOWN" = "404" ]

echo "[7/7] Verifying graceful SIGTERM shutdown of qtun agent..."
kill -TERM "$AGENT_PID"
wait "$AGENT_PID"
AGENT_PID=""

echo "✅ E2E Test Passed: PQC transport, token auth, routing, Basic Auth, IP whitelist, and graceful shutdown verified."
