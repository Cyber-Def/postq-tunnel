# Common use cases

## 1. Self-hosted vLLM / OpenAI-compatible LLM API
Suppose you run [vLLM](https://docs.vllm.ai/) (or SGLang, `llama-server`, MLX-LM, or Ollama) on a workstation or home GPU server (`127.0.0.1:8000`) and want to use it from Cursor, Continue, n8n, Python scripts, or mobile apps on the road without exposing `/metrics` or letting a leaked key saturate VRAM.

Start `qtun` with Bearer API key auth, `/v1/` path restriction, a generous TTFT timeout, and GPU concurrency caps:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_API_KEY="sk-primary-key,sk-rotation-key"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub vllm \
  -local 127.0.0.1:8000 \
  -allow-path "/v1/,/health" \
  -host-header rewrite \
  -response-timeout 3m \
  -max-rps 5 \
  -max-concurrency 8 \
  -max-concurrency-per-ip 2 \
  -max-body-size 20MB
```
Point any OpenAI-compatible client to `https://vllm.tunnels.yourdomain.com/v1` with `Authorization: Bearer sk-primary-key`. SSE streaming tokens flush immediately while edge auth headers are stripped before reaching vLLM.

## 2. Exposing a local MCP server (Streamable HTTP) with WAG or Bearer Auth

### Option A: Per-agent Workload Authorization Grant (WAG + Post-Quantum ML-DSA-65)
Configure your trusted Workload Identity Provider once on `qtunnel` using [`deploy/wag.example.json`](../../deploy/wag.example.json):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_WAG_CONFIG="/etc/qtunnel/wag.json"
./qtunnel
```
Then expose your local MCP server (even if the local server has no built-in OAuth implementation):
```bash
export QTUN_TOKEN="replace-with-strong-random-token"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub mytools \
  -local 127.0.0.1:3001 \
  -wag-profile anthropic \
  -wag-scopes "mcp:read,tools:execute" \
  -allow-path "/mcp" \
  -host-header rewrite \
  -response-timeout 5m \
  -max-concurrency-per-ip 4
```
`qtunnel` automatically serves RFC 9728 (`/.well-known/oauth-protected-resource/mcp`), RFC 8414 (`/.well-known/oauth-authorization-server`), JWKS (`/.well-known/jwks.json`), and `/oauth/token` (minting post-quantum `ML-DSA-65` access tokens), strips external `Authorization` headers, and logs per-agent `wag_principal` telemetry for `insight`.

### Option B: Static Bearer API key
Modern MCP servers often enforce `Host: localhost` checks for DNS-rebinding protection and require Bearer authentication when accessed remotely:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_API_KEY="mcp-secret-key"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub mytools \
  -local 127.0.0.1:3001 \
  -allow-path "/mcp" \
  -host-header rewrite \
  -response-timeout 5m \
  -max-concurrency-per-ip 4
```
Register the remote MCP server in Claude Code:
```bash
claude mcp add --transport http mytools https://mytools.tunnels.yourdomain.com/mcp \
  --header "Authorization: Bearer mcp-secret-key"
```

## 3. On-demand phone previews managed by an AI coding agent (`qtun mcp`)
When `qtun mcp` is configured in Claude Code or Cursor, you can ask: *"Show me a preview of my Vite app on my phone."*

The agent calls `open_tunnel(port=5173, auth_mode="basic", ttl_minutes=30)` and receives a random `https://mcp-xxxxxxxxxxxx.tunnels.yourdomain.com` URL plus a one-time generated username and password. The agent cannot disable authentication, target non-loopback hosts, or exceed the `-max-ttl` set by you, and the tunnel closes automatically when the TTL expires or your coding session ends.

## 4. Receiving webhooks on local automation tools (n8n, Langflow)
Expose **only** the `/webhook/` path publicly while keeping the admin UI completely unreachable from the internet:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub n8n-hooks \
  -local 127.0.0.1:5678 \
  -allow-path "/webhook/" \
  -max-rps 10 \
  -max-concurrency 16 \
  -max-body-size 5MB
```
For admin UI access, mount a separate subdomain protected by `-allow-ip` (VPN CIDR) and `-auth`.

## 5. Overnight security & operations review (`insight`)
Pipe structured JSON logs from your VPS into `qtun insight` on your GPU workstation running vLLM (or use `-no-llm` directly on the VPS):
```bash
# With local vLLM (auto-detects served model from /v1/models)
ssh vps "journalctl -u qtunnel --since '12h ago' -o cat" | \
  qtun insight -llm-url http://127.0.0.1:8000/v1

# Deterministic summary without an LLM
qtunnel insight -log-file /var/log/qtunnel.json -metrics-url http://127.0.0.1:9090/metrics -no-llm
```
