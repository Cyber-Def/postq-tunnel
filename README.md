# AI-ready PostQ-Tunnel
[![Go CI Build](https://github.com/Cyber-Def/postq-tunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/Cyber-Def/postq-tunnel/actions/workflows/ci.yml)

[Installation](docs/en/1_INSTALL.md) | [Architecture & Features](docs/en/2_FEATURES.md) | [Use Cases](docs/en/3_USECASES.md) | [Security](SECURITY.md)

`PostQ-Tunnel` is an **AI-ready, quantum-resistant HTTP/HTTPS reverse proxy** for exposing self-hosted LLM servers (**vLLM**, SGLang, llama.cpp, MLX-LM, Ollama), remote **MCP servers**, agent webhooks, and local dev apps to the internet. It compiles into two standalone Go binaries (`qtunnel` for the edge server and `qtun` for the client agent) with no Caddy, OpenSSH, or Python on the host. 

## Overview

The control channel between the agent and the server requires `X25519MLKEM768` over TLS 1.3 (Go 1.27+) without classical curve fallback or session ticket resumption (`SessionTicketsDisabled: true`). This protects recorded traffic against Store-Now-Decrypt-Later decryption and blocks active curve-downgrade attempts.

Concurrent HTTP, SSE, and WebSocket requests travel over one persistent connection through Yamux stream multiplexing with immediate flushing (`FlushInterval: -1`) for zero-latency LLM token streaming and MCP Streamable HTTP. Each tunnel enforces its own access and resource policies at the edge before traffic reaches the agent:
- **Control-plane auth**: Agents authenticate with a shared token (`QTUN_TOKEN`) using protocol `v3` with strict unknown-field rejection (`DisallowUnknownFields`).
- **Workload Authorization Grant (WAG) & PQC MCP Gateway**: Powered by [`github.com/Cyber-Def/go-wag`](https://github.com/Cyber-Def/go-wag), `qtunnel` can act as an edge OAuth/WAG gateway (`-wag-config` / `QTUN_WAG_CONFIG` on the server; `-wag-profile` / `-wag-scopes` on `qtun`) for remote MCP servers and AI APIs. Supports both **two-step OAuth/WAG** (built-in RFC 9728 / RFC 8414 discovery + RFC 7523 `/oauth/token` minting post-quantum **ML-DSA-65** RFC 9068 `at+jwt` tokens for Claude Managed Agents) and **direct-bearer** (`claude_tag`) verification, with mandatory shared-issuer tenant isolation, single-use `jti` replay protection, per-agent `wag_principal` telemetry, and automatic stripping of external `Authorization` and spoofed `X-QTUN-Agent-*` headers.
- **API Key & Basic Auth**: Protect OpenAI-compatible inference endpoints and remote MCP servers with Bearer / `X-API-Key` authentication (`-api-key` / `QTUN_API_KEY`, supporting multiple keys for rotation) or browser UIs with Basic Auth (`-auth` / `QTUN_AUTH`). All auth modes are mutually exclusive per tunnel, share sliding-window brute-force lockout, and strip edge credentials before forwarding upstream.
- **GPU & endpoint protection**: Per-tunnel IP/CIDR allowlists (`-allow-ip`), URL path prefix allowlists (`-allow-path`, e.g., `/v1/` or `/mcp`), Host header rewriting (`-host-header rewrite`), custom response header timeouts (`-response-timeout` returning `504` on timeout without aborting active streams), per-IP RPS caps (`-max-rps`), global/per-IP active concurrency caps (`-max-concurrency`, `-max-concurrency-per-ip`), and request body size limits (`-max-body-size`).
- **Agent-managed ephemeral tunnels (`qtun mcp`)**: Built-in stdio MCP server letting coding agents (Claude Code, Cursor, Codex) open temporary localhost tunnels under hardcoded Go invariants (loopback port only, random subdomain, mandatory generated credentials or operator-allowlisted `-wag-profiles`, strict TTL, and max-tunnel caps). The `qtunnel` server binary never imports the MCP SDK.
- **Offline ops analysis (`qtun insight` / `qtunnel insight`)**: Two-stage security & ops analyzer that deterministically aggregates structured JSON logs + `/metrics` (stripping attacker-controlled free text to block prompt injection) and optionally generates a read-only narrative report via any local OpenAI-compatible `/v1/chat/completions` server (vLLM, llama.cpp, SGLang, Ollama `/v1`).

In production, CertMagic obtains Let's Encrypt certificates on demand only for registered subdomains and reuses the managed certificate on the `:4443` control plane. Prometheus `/metrics`, `/healthz`, and `/readyz` endpoints listen on `127.0.0.1:9090` by default.

## Architecture

### Connection flow

```mermaid
sequenceDiagram
    participant Client as 🤖 AI Client / Browser / MCP
    participant Edge as 🖥️ Edge Server (qtunnel)
    participant Agent as 🔌 Agent (qtun)
    participant Local as 💻 Local Service (vLLM / MCP / App)

    Agent->>Edge: Strict PQC TLS 1.3 Dial :4443 (X25519MLKEM768 + Cert Verification)
    Agent->>Edge: Yamux Handshake v3 (token, subdomain, auth/wag_profile, allow_paths, host_header, limits, timeout)
    Edge-->>Agent: Handshake OK → subdomain, transport & edge policy registered

    Client->>Edge: HTTPS Request (Host: llm.domain.com, Authorization: Bearer ...)
    Edge->>Edge: IP Allowlist → Per-IP RPS → Auth + Strip Header → Path Allowlist → Concurrency → Body Limit
    Edge->>Agent: Open Yamux stream (Host rewritten if configured)
    Agent->>Local: TCP Dial localhost:PORT
    Local-->>Agent: HTTP / SSE Stream Response
    Agent-->>Edge: Stream response bytes (immediate flush)
    Edge-->>Client: HTTPS / SSE Response
```

### Component overview

```mermaid
graph TB
    subgraph Internet
        U[🤖 OpenAI SDK / Claude Code / Browser]
    end

    subgraph "Edge Server (qtunnel)"
        EH["HTTP/HTTPS Proxy :8080 / :443<br/>ReverseProxy (SSE-ready) + Edge Policy Chain"]
        EP["PQC Listener :4443<br/>Strict TLS 1.3 / X25519MLKEM768"]
        ER["Registry<br/>subdomain → Session + Policy + Transport + Limiters"]
        EM["Metrics 127.0.0.1:9090<br/>/healthz /readyz /metrics"]
        EH --> ER
        EP --> ER
    end

    subgraph "Agent Host / GPU Workstation (qtun)"
        AG["Agent (qtun / qtun mcp)<br/>yamux.Client"]
        LS["Local Services<br/>vLLM :8000 / MCP :3001 / Vite :5173"]
        IN["qtun insight<br/>Log Aggregator → Local OpenAI-Compatible LLM"]
        AG --> LS
    end

    U -->|"HTTPS / SSE / WebSocket"| EH
    AG -->|"PQC TLS + Yamux"| EP
    EH -.->|"Yamux Stream"| AG
```

### Security layers

```mermaid
graph LR
    C[Agent Connection] --> RL[Per-IP Token Bucket<br/>10 handshakes/s + cap 64]
    RL --> TLS[Strict TLS 1.3<br/>X25519MLKEM768 Only]
    TLS --> PV[Protocol v3<br/>Strict Unknown-Field Rejection]
    PV --> AUTH[Token Auth<br/>Constant-Time]
    AUTH --> SUB[Subdomain & Policy<br/>Validation]
    SUB --> CAP[Tunnel Cap<br/>max 100]
    CAP --> REG[Registry + Isolated Transport<br/>& Limiters]
    REG --> OK[✅ Tunnel Active]
```

## Getting started

### Build from source

```bash
# Build both binaries into bin/ (qtun and qtunnel)
make build

# Or build directly with Go
go build -o bin/ ./cmd/...
```

### Docker quick start

```bash
# Clone and run with Docker Compose (local HTTP mode)
cd deploy/
docker compose up

# Test the tunnel (agent mounts subdomain "demo")
curl -H "Host: demo.localhost" http://localhost:8080/
```

### Run the edge server in production

```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com"
export QTUN_TOKEN="replace-with-strong-random-token"
# Optional: cap maximum per-tunnel response header timeout (default 10m)
export QTUN_MAX_RESPONSE_TIMEOUT="10m"
./qtunnel
```

The server listens on three ports:
- `:80` and `:443`: automatic HTTPS with On-Demand Let's Encrypt certificates (CertMagic) for registered subdomains.
- `:4443`: PQC TLS agent control plane, reusing the CertMagic certificate unless custom `-tls-cert` and `-tls-key` files are given.
- `127.0.0.1:9090`: Prometheus metrics, `/healthz`, and `/readyz` endpoints (override with `-metrics-addr` or `QTUN_METRICS_ADDR`).

## AI-ready workflows

### 1. Expose a self-hosted vLLM / OpenAI-compatible inference server

Keep `vllm serve` bound to `127.0.0.1:8000` and let `qtunnel` enforce Bearer API keys, path restriction (`/v1/` only, hiding `/metrics`), long TTFT timeouts for reasoning/long-context models, concurrency caps to protect GPU KV-cache, and body size caps:

```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_API_KEY="sk-live-primary-key,sk-live-rotation-key"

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

Point any OpenAI-compatible client (Cursor, Continue, n8n OpenAI node, Python `openai` SDK, mobile apps) to `https://vllm.tunnels.yourdomain.com/v1` with `Authorization: Bearer sk-live-primary-key` (or `X-API-Key`). The same command works with SGLang, `llama-server` (llama.cpp), MLX-LM, or Ollama (`-local 127.0.0.1:11434`).

### 2. Expose a local MCP server (Streamable HTTP) with WAG or API Key auth

Local MCP SDK servers enforce DNS-rebinding `Host` header checks and require remote authentication. Instead of sharing a static API key across all AI agents, configure trusted Workload Identity Provider profiles once on `qtunnel` (`-wag-config deploy/wag.example.json` / `QTUN_WAG_CONFIG`) and let `qtunnel` handle RFC 9728 / RFC 8414 discovery, RFC 7523 WAG verification, and post-quantum **ML-DSA-65** `at+jwt` access tokens at the edge:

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

WAG-capable MCP clients (e.g. Claude Managed Agents) automatically discover `https://mytools.tunnels.yourdomain.com/.well-known/oauth-protected-resource/mcp`, exchange their short-lived WAG at `/oauth/token` for an `ML-DSA-65` access token, and reach your local MCP server with `Authorization` stripped and verified `X-QTUN-Agent-Principal` / `X-QTUN-Agent-Scopes` headers injected.

For simpler static-token MCP clients, `-api-key` (`QTUN_API_KEY`) continues to work:

```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_API_KEY="mcp-secret-token"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub mytools \
  -local 127.0.0.1:3001 \
  -allow-path "/mcp" \
  -host-header rewrite \
  -response-timeout 5m \
  -max-concurrency-per-ip 4
```

Connect from Claude Code:

```bash
claude mcp add --transport http mytools https://mytools.tunnels.yourdomain.com/mcp \
  --header "Authorization: Bearer mcp-secret-token"
```

### 3. Let an AI coding agent manage ephemeral tunnels (`qtun mcp`)

Register `qtun mcp` as a local stdio MCP server (for example in Claude Code or Cursor):

```json
{
  "mcpServers": {
    "postq-tunnel": {
      "command": "/path/to/qtun",
      "args": [
        "mcp",
        "-server", "tunnels.yourdomain.com:4443",
        "-max-ttl", "1h",
        "-max-tunnels", "3",
        "-allow-ports", "3000-3999,5173,8000,8080"
      ],
      "env": {
        "QTUN_TOKEN": "replace-with-strong-random-token"
      }
    }
  }
}
```

Tools exposed: `open_tunnel`, `list_tunnels`, `close_tunnel`.
Safety invariants enforced in Go code (cannot be overridden by the model):
- Accepts only a TCP port number and always dials validated loopback (`127.0.0.1` / `::1`); privileged ports (`<1024`) are blocked by default.
- Always assigns a random `mcp-<hex>` subdomain and high-entropy generated credentials (`basic` or `bearer` — no unauthenticated mode exists).
- Auto-closes every tunnel after TTL expiry (capped by `-max-ttl`) and immediately on MCP session exit.

### 4. Offline log & security analysis (`qtun insight` / `qtunnel insight`)

Analyze structured edge logs from your GPU workstation (where vLLM / llama.cpp / Ollama runs) without exposing logs to external cloud APIs:

```bash
# Deterministic report (no LLM required — works on any VPS or in cron)
qtunnel insight -log-file /var/log/qtunnel.json -metrics-url http://127.0.0.1:9090/metrics -no-llm

# Pipe logs from a VPS to a local vLLM server on your GPU workstation (auto-discovers model via /v1/models)
ssh vps "journalctl -u qtunnel --since '12h ago' -o cat" | \
  qtun insight -llm-url http://127.0.0.1:8000/v1

# Works identically with Ollama (/v1) or llama.cpp (llama-server)
ssh vps "journalctl -u qtunnel --since '12h ago' -o cat" | \
  qtun insight -llm-url http://127.0.0.1:11434/v1 -model qwen2.5:14b
```

Security guarantees for `insight`:
- **Prompt-injection defense**: a deterministic Go pre-aggregator extracts only validated IPs, DNS subdomain labels, timestamps, enums, and counters — raw `User-Agent`, paths, and error strings never reach the LLM.
- **Read-only, zero tools**: LLM requests carry no `tools`/`functions` and cannot change server state.
- **Local by default**: non-loopback `-llm-url` endpoints are rejected unless `-allow-remote-llm` is explicitly passed.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, accepted risks, and vulnerability disclosure policy.

| Layer | Mechanism |
|---|---|
| Transport | TLS 1.3 with `X25519MLKEM768` only (no classical fallback, no session tickets) and server certificate verification by default |
| Agent auth | Constant-time token verification (`QTUN_TOKEN` required in production) |
| Handshake | Protocol `v3`, 8KB payload cap, and strict `DisallowUnknownFields()` fail-closed parsing |
| Connection | Bounded per-IP token-bucket rate limit (10/s), 64 max concurrent handshakes, 100 max tunnels, 256 max streams per tunnel |
| Edge policy | IP/CIDR allowlist, per-IP RPS & global/per-IP concurrency caps, **Workload Authorization Grant (WAG)** (`as` mode minting RFC 9964 `ML-DSA-65` `at+jwt` + `direct` `claude_tag` mode, tenant isolation, single-use `jti` replay protection, DNS-pinning SSRF guard) or Basic Auth / multi-key Bearer & `X-API-Key` auth (with credential & spoofed header stripping and 20-fail/30s lockout), path prefix allowlist (traversal-safe), Host rewriting, body size cap, per-tunnel response timeout (`504`) |
| Agent MCP (`qtun mcp`) | Loopback-only numeric port targeting, mandatory random credentials or operator-allowlisted `-wag-profiles`, random subdomains, hard TTL & max-tunnel caps, logs isolated to `stderr`, zero MCP SDK in `qtunnel` |
| Ops analysis (`insight`) | Deterministic log sanitization before LLM synthesis, read-only zero-tool completions, loopback LLM guard by default |
