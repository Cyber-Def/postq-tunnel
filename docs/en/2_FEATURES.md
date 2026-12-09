# Architecture and capabilities (PostQ-Tunnel)

PostQ-Tunnel (`qtun` / `qtunnel`) replaces a `Caddy + OpenSSH` setup or closed hosted tunneling tools with two standalone Go binaries built for post-quantum security and modern AI workloads.

## Transport and OS isolation

Traffic between the local agent and the VPS gateway runs over TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`, based on `ML-KEM-768`), with classical fallback and TLS session tickets disabled. This protects recorded traffic against "Store Now, Decrypt Later" attacks and prevents active curve downgrades.

Unlike reverse SSH tunnels, `qtunnel` multiplexes streams inside the Go proxy process — connecting agents never receive OS accounts or shell access on the VPS.

## Multiplexing, streaming, and Protocol v3

1. The agent holds a single persistent PQC TLS connection to the edge server and multiplexes concurrent HTTP, SSE, and WebSocket traffic over Yamux streams.
2. Handshake protocol `v3` sends per-tunnel edge policies (including server-referenced WAG profiles and scopes) at mount time and parses JSON with `DisallowUnknownFields()`, ensuring version or policy mismatches always fail closed.
3. Each active tunnel owns an isolated `http.Transport` with its own `ResponseHeaderTimeout` (`-response-timeout`, returning `504 Gateway Timeout` on timeout) and immediate streaming flushes (`FlushInterval: -1`), supporting long-TTFT reasoning models, SSE token streams, and persistent MCP Streamable HTTP streams without premature cutoffs.

## AI-ready edge controls

Every policy is enforced at the edge VPS before traffic consumes local bandwidth or GPU compute:

- **Workload Authorization Grant (WAG) Edge Gateway (`-wag-config`, `-wag-profile`, `-wag-scopes`)**: Uses [`github.com/Cyber-Def/go-wag`](https://github.com/Cyber-Def/go-wag) (pure Go 1.27 stdlib, zero external dependencies) to protect remote MCP servers and AI endpoints with per-agent short-lived identities instead of shared static keys. Supports built-in OAuth/WAG Authorization Server mode (`mode: "as"`, serving RFC 9728/8414 discovery + RFC 7523 `/oauth/token` and minting post-quantum **ML-DSA-65** RFC 9068 `at+jwt` tokens) as well as direct-bearer mode (`mode: "direct"`, e.g. `claude_tag`), with tenant isolation, single-use `jti` replay protection, and spoof-proof `X-QTUN-Agent-*` identity forwarding.
- **IP/CIDR allowlists (`-allow-ip`)**: Drops unauthorized sources with `403`, honoring `X-Forwarded-For` only from explicitly configured `QTUN_TRUSTED_PROXIES`.
- **Bearer / `X-API-Key` auth (`-api-key` / `QTUN_API_KEY`)**: Constant-time verification across one or multiple keys (for zero-downtime key rotation), sharing sliding-window brute-force lockout (`429`) with Basic Auth (`-auth`). Edge auth headers are stripped before forwarding upstream so tunnel secrets never leak into local services or logs.
- **Path allowlists (`-allow-path`)**: Restricts public exposure to exact route prefixes (such as `/v1/`, `/mcp`, or `/webhook/`), blocking path-traversal sequences (`..`, `%2e%2e`, `\`) and hiding admin or `/metrics` routes.
- **Host header rewriting (`-host-header`)**: Rewrites the upstream `Host` header (or uses `-host-header rewrite` to match `-local`) for services enforcing local `Host` checks (MCP SDK servers, Ollama, Vite 6+, local vhosts).
- **GPU & DoS protection**: Combines bounded per-IP RPS limiting (`-max-rps`), global and per-IP in-flight concurrency caps (`-max-concurrency`, `-max-concurrency-per-ip`), and request body size limits (`-max-body-size` -> `413`).

## Agent-controlled tunnels (`qtun mcp`)

`qtun mcp` exposes `open_tunnel`, `list_tunnels`, and `close_tunnel` over MCP `stdio` (with all logs routed strictly to `stderr`). Safety policies are hardcoded in Go and bounded by operator CLI flags: loopback-only numeric port targeting, random subdomains, mandatory generated credentials (`basic` or `bearer`), automatic TTL expiry, and active tunnel caps.

## Offline operational insight (`insight`)

`qtun insight` and `qtunnel insight` read structured JSON server logs (from `-log-file` or `stdin`) and optional `/metrics` snapshots outside the traffic path:
1. **Deterministic aggregation** extracts only validated IPs, DNS subdomain labels, timestamps, enums, and counters — neutralizing indirect prompt injection and supporting `-no-llm` / `-json` output without any model.
2. **Read-only LLM narrative** optionally queries a local OpenAI-compatible `/v1/chat/completions` endpoint (default `http://127.0.0.1:8000/v1` for vLLM; also compatible with llama.cpp, SGLang, MLX-LM, and Ollama `/v1`) with zero tool access and a loopback-only default guard.
