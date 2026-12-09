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
AGENT_AI_PID=""
AGENT_WAG_PID=""
SERVER_PID=""
HTTP_PID=""

cleanup() {
    echo "Cleaning up processes..."
    for pid in "$AGENT_PID" "$AGENT_AUTH_PID" "$AGENT_WL_PID" "$AGENT_AI_PID" "$AGENT_WAG_PID" "$SERVER_PID" "$HTTP_PID"; do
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

echo "[1/8] Building binaries..."
mkdir -p bin
go build -o bin/ ./cmd/...

echo "[2/8] Starting dummy backend service on port ${BACKEND_PORT}..."
echo "E2E_SUCCESS_PAYLOAD" > "${TEST_DIR}/index.html"
mkdir -p "${TEST_DIR}/v1"
echo '{"data":[{"id":"vllm-test-model"}]}' > "${TEST_DIR}/v1/models"
python3 -m http.server "$BACKEND_PORT" -b 127.0.0.1 -d "$TEST_DIR" >/dev/null 2>&1 &
HTTP_PID=$!
wait_for_url "http://127.0.0.1:${BACKEND_PORT}/"

echo "[3/8] Starting Edge Server (qtunnel) with token auth and WAG config..."
WAG_CFG="${TEST_DIR}/wag.json"
cat >"$WAG_CFG" <<'EOF'
{
  "signing_algorithm": "ML-DSA-65",
  "access_token_ttl": "5m",
  "allow_insecure_localhost": true,
  "profiles": {
    "anthropic": {
      "mode": "as",
      "providers": [
        {
          "id": "anthropic-e2e",
          "issuer": "https://identity.anthropic.com/agents",
          "tenant_claim_name": "tenant",
          "tenant_claim_value": "org_e2e"
        }
      ],
      "allowed_scopes": ["mcp:read"],
      "default_scopes": ["mcp:read"]
    }
  }
}
EOF
SERVER_LOG="${TEST_DIR}/qtunnel.json.log"
QTUN_TOKEN="$TEST_TOKEN" ./bin/qtunnel \
    -http-addr "127.0.0.1:${HTTP_PORT}" \
    -pqc-addr "127.0.0.1:${PQC_PORT}" \
    -metrics-addr "127.0.0.1:${METRICS_PORT}" \
    -wag-config "$WAG_CFG" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
wait_for_url "http://127.0.0.1:${METRICS_PORT}/readyz"

# Verify -healthcheck CLI probe works against the live server
./bin/qtunnel -healthcheck -metrics-addr "127.0.0.1:${METRICS_PORT}"

echo "[4/8] Verifying unauthorized agent rejection..."
if ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub badtok -local "127.0.0.1:${BACKEND_PORT}" -token "wrong-token" -insecure >/dev/null 2>&1; then
    echo "❌ Agent with invalid token was unexpectedly accepted!"
    exit 1
fi

echo "[5/8] Starting authenticated agents (plain, basic-auth, ip-whitelist, ai-vllm, wag-mcp)..."
QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub e2e -local "127.0.0.1:${BACKEND_PORT}" -insecure &
AGENT_PID=$!

QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub authed -local "127.0.0.1:${BACKEND_PORT}" -auth "alice:s3cr3t" -insecure &
AGENT_AUTH_PID=$!

QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun -server "127.0.0.1:${PQC_PORT}" -sub locked -local "127.0.0.1:${BACKEND_PORT}" -allow-ip "198.51.100.0/24" -insecure &
AGENT_WL_PID=$!

QTUN_TOKEN="$TEST_TOKEN" QTUN_API_KEY="sk-e2e-primary,sk-e2e-backup" ./bin/qtun \
    -server "127.0.0.1:${PQC_PORT}" \
    -sub vllm \
    -local "127.0.0.1:${BACKEND_PORT}" \
    -allow-path "/v1/" \
    -host-header rewrite \
    -response-timeout 120s \
    -max-rps 20 \
    -max-concurrency 8 \
    -max-body-size 1MB \
    -insecure &
AGENT_AI_PID=$!

QTUN_TOKEN="$TEST_TOKEN" ./bin/qtun \
    -server "127.0.0.1:${PQC_PORT}" \
    -sub mcpwag \
    -local "127.0.0.1:${BACKEND_PORT}" \
    -wag-profile anthropic \
    -wag-scopes "mcp:read" \
    -allow-path "/mcp" \
    -host-header rewrite \
    -insecure &
AGENT_WAG_PID=$!

# Wait until all 5 tunnels are mounted
for ((i = 1; i <= 30; i++)); do
    if curl_local -s "http://127.0.0.1:${METRICS_PORT}/metrics" | grep -q "^qtun_active_tunnels 5$"; then
        break
    fi
    sleep 0.2
done

echo "[6/8] Verifying HTTP routing, Basic Auth, API Key auth, path allowlist, and IP Whitelist..."
RESPONSE=$(curl_local -s -f -H "Host: e2e.localhost" "http://127.0.0.1:${HTTP_PORT}/")
echo "$RESPONSE" | grep -q "E2E_SUCCESS_PAYLOAD"

# Basic Auth: no creds -> 401, wrong creds -> 401, valid creds -> 200
CODE_NO_AUTH=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_NO_AUTH" = "401" ]

CODE_BAD_AUTH=$(curl_local -s -o /dev/null -w "%{http_code}" -u "alice:wrong" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_BAD_AUTH" = "401" ]

AUTH_BODY=$(curl_local -s -f -u "alice:s3cr3t" -H "Host: authed.localhost" "http://127.0.0.1:${HTTP_PORT}/")
echo "$AUTH_BODY" | grep -q "E2E_SUCCESS_PAYLOAD"

# AI-ready Bearer / X-API-Key auth + path allowlist (/v1/)
CODE_NO_KEY=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: vllm.localhost" "http://127.0.0.1:${HTTP_PORT}/v1/models")
[ "$CODE_NO_KEY" = "401" ]

CODE_BAD_KEY=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: vllm.localhost" -H "Authorization: Bearer wrong" "http://127.0.0.1:${HTTP_PORT}/v1/models")
[ "$CODE_BAD_KEY" = "401" ]

VLLM_BODY=$(curl_local -s -f -H "Host: vllm.localhost" -H "Authorization: Bearer sk-e2e-primary" "http://127.0.0.1:${HTTP_PORT}/v1/models")
echo "$VLLM_BODY" | grep -q "vllm-test-model"

VLLM_XKEY=$(curl_local -s -f -H "Host: vllm.localhost" -H "X-API-Key: sk-e2e-backup" "http://127.0.0.1:${HTTP_PORT}/v1/models")
echo "$VLLM_XKEY" | grep -q "vllm-test-model"

CODE_BLOCKED_PATH=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: vllm.localhost" -H "Authorization: Bearer sk-e2e-primary" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_BLOCKED_PATH" = "403" ]

# IP Whitelist: 127.0.0.1 is not in 198.51.100.0/24 -> 403, even with spoofed X-Forwarded-For!
CODE_WL_SPOOF=$(curl_local -s -o /dev/null -w "%{http_code}" \
    -H "Host: locked.localhost" \
    -H "X-Forwarded-For: 198.51.100.42" \
    "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_WL_SPOOF" = "403" ]

# WAG edge MCP gateway: PRM, AS metadata, ML-DSA-65 AKP JWKS, and 401 challenge on /mcp
PRM_BODY=$(curl_local -s -f -H "Host: mcpwag.localhost" "http://127.0.0.1:${HTTP_PORT}/.well-known/oauth-protected-resource/mcp")
echo "$PRM_BODY" | grep -q "urn:ietf:params:oauth:grant-profile:wag"

AS_BODY=$(curl_local -s -f -H "Host: mcpwag.localhost" "http://127.0.0.1:${HTTP_PORT}/.well-known/oauth-authorization-server")
echo "$AS_BODY" | grep -q "urn:ietf:params:oauth:grant-type:jwt-bearer"

JWKS_BODY=$(curl_local -s -f -H "Host: mcpwag.localhost" "http://127.0.0.1:${HTTP_PORT}/.well-known/jwks.json")
echo "$JWKS_BODY" | grep -q '"kty":"AKP"'
echo "$JWKS_BODY" | grep -q '"alg":"ML-DSA-65"'

CODE_WAG_NO_AUTH=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: mcpwag.localhost" "http://127.0.0.1:${HTTP_PORT}/mcp")
[ "$CODE_WAG_NO_AUTH" = "401" ]

# Unknown subdomain -> 404
CODE_UNKNOWN=$(curl_local -s -o /dev/null -w "%{http_code}" -H "Host: missing.localhost" "http://127.0.0.1:${HTTP_PORT}/")
[ "$CODE_UNKNOWN" = "404" ]

echo "[7/8] Verifying qtun insight deterministic log & metrics analysis..."
INSIGHT_OUT=$(./bin/qtun insight -log-file "$SERVER_LOG" -metrics-url "http://127.0.0.1:${METRICS_PORT}/metrics" -no-llm)
echo "$INSIGHT_OUT" | grep -q "Deterministic Summary"
echo "$INSIGHT_OUT" | grep -q "vllm"
echo "$INSIGHT_OUT" | grep -q "qtun_auth_failures_total"

echo "[8/8] Verifying graceful SIGTERM shutdown of qtun agent..."
kill -TERM "$AGENT_PID"
wait "$AGENT_PID"
AGENT_PID=""

echo "✅ E2E Test Passed: PQC transport, token auth, routing, Basic Auth, API Key auth, path allowlist, IP whitelist, insight telemetry, and graceful shutdown verified."
