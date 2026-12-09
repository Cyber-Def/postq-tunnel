# PostQ-Tunnel security and threat model

## 1. System overview

PostQ-Tunnel has two binaries. The edge server (`qtunnel`) runs on a public host and terminates incoming HTTP/HTTPS requests. The agent (`qtun`) runs inside a private or local network, dials out to the edge server, and forwards incoming streams to a local HTTP service.

All control-plane and tunneled bytes between `qtun` and `qtunnel` run over TLS 1.3 using `X25519MLKEM768`.

## 2. Threat model

The design assumes six attacker profiles:
1. A passive network observer who records encrypted traffic between the agent and the server to decrypt it later with a quantum computer ("Store Now, Decrypt Later", or SNDL).
2. An active network attacker who can drop, alter, inject, delay, or attempt to downgrade packets between the agent and the server.
3. An internet client sending malformed HTTP requests, spoofed forwarding headers, credential-stuffing traffic, oversized payloads, or path-traversal probes to the edge server.
4. An unauthenticated or malicious agent trying to claim subdomains, exhaust tunnel or stream slots, or flood handshakes on `:4443`.
5. A prompt-injected or misbehaving local AI coding agent controlling `qtun mcp` that attempts to expose internal LAN/cloud-metadata hosts, open unauthenticated tunnels, bind privileged ports, or keep tunnels open indefinitely.
6. An external attacker attempting indirect prompt injection against `qtun insight` / `qtunnel insight` by planting malicious instructions inside HTTP paths, headers, or malformed hostnames that end up in edge logs.

## 3. Security properties and mitigations

### 3.1 Post-quantum cryptography and crypto hygiene

Control-plane TLS 1.3 connections accept only `X25519MLKEM768`, which pairs classical `X25519` with lattice-based `ML-KEM-768`. Classical-only curves are disabled, and both sides verify the negotiated curve after handshake via `ConnectionState().CurveID`.

Agents verify the server certificate against system roots by default (matching Let's Encrypt certificates managed by CertMagic in production) or against a custom PEM file supplied with `-ca-cert`. Disabling verification requires `-insecure` or `QTUN_INSECURE=true`, intended only for local testing.

Ephemeral key generation, key derivation, and memory zeroing are handled by Go's standard `crypto/tls` package. `SessionTicketsDisabled: true` turns off TLS 1.3 session ticket resumption on the control plane so each connection performs a fresh key exchange.

### 3.2 DoS and resource limits

Before running a TLS handshake, the server enforces a per-IP token bucket of `10` handshakes per second across at most `10,000` tracked IPs, along with a global cap of `64` concurrent in-flight handshakes.

`Registry` permits up to `100` active tunnels and `256` concurrent streams per tunnel. Yamux sessions set `MaxStreamWindowSize = 1MB`, `StreamCloseTimeout = 5m`, and `AcceptBacklog = 256`.

Per-tunnel data-plane protections safeguard local GPUs (vLLM, SGLang, llama.cpp), MCP servers, and webhook endpoints:
- `-max-rps`: bounded per-IP token bucket rate limiter (`429 Too Many Requests`).
- `-max-concurrency` and `-max-concurrency-per-ip`: active in-flight request limits (`429 Too Many Requests`), protecting VRAM/KV-cache against low-RPS long-generation saturation.
- `-max-body-size`: enforces `http.MaxBytesReader` and `Content-Length` checks (`413 Request Entity Too Large`).
- `-response-timeout`: per-tunnel `ResponseHeaderTimeout` on an isolated `http.Transport` (`504 Gateway Timeout`), bounded by the server's `-max-response-timeout` ceiling (default `10m`) while leaving SSE/chunked streams unbuffered and unaffected after headers arrive.

Handshake request and response decoders enforce `ProtocolVersion = "v3"`, cap reads at `8KB` with `io.LimitReader`, and enable `json.Decoder.DisallowUnknownFields()` so unknown or mismatched security policy fields always fail closed instead of silently registering an unprotected tunnel.

### 3.3 Access control and protocol checks

Agents authenticate during handshake with a shared token (`QTUN_TOKEN` or `-token`) checked via `subtle.ConstantTimeCompare`. When `QTUN_DOMAIN` is set, the server refuses to start without a token unless `-allow-unauthenticated` is passed explicitly.

Edge middleware executes in a fail-closed order (`Strip Untrusted Agent Headers → IP Whitelist → Per-IP RPS → Auth (WAG / Basic / API Key) → Path Allowlist → Concurrency → Body Size → Proxy`):
- **Spoofed Identity Header Stripping**: incoming `X-QTUN-Agent-Principal`, `X-QTUN-Agent-Issuer`, `X-QTUN-Agent-Scopes`, and `X-QTUN-Auth-Alg` headers from external clients are unconditionally deleted on every request before auth/proxying.
- **IP Whitelist (`-allow-ip`)**: ignores `X-Forwarded-For` unless `RemoteAddr` matches `QTUN_TRUSTED_PROXIES`.
- **Workload Authorization Grant (`-wag-config` on `qtunnel`, `-wag-profile` / `-wag-scopes` on `qtun`)**: powered by zero-dependency `github.com/Cyber-Def/go-wag`. Trusted Workload Identity Providers are defined exclusively by the server operator (preventing agents from injecting arbitrary issuers or causing SSRF). Supports both `mode: "as"` (serving RFC 9728 / RFC 8414 metadata and RFC 7523 `/oauth/token` locally on the edge, minting short-lived post-quantum **ML-DSA-65** RFC 9068 `at+jwt` tokens scoped strictly to the tunnel subdomain and allowed paths, with no refresh tokens) and `mode: "direct"` (`claude_tag` / direct-bearer). Enforces mandatory tenant isolation on shared issuers (e.g., `https://identity.anthropic.com/agents`), DNS-pinning SSRF protection on JWKS/discovery fetches, single-use `(registrationID, jti)` replay protection, compound `PrincipalKey` attribution (never `sub` alone or untrusted `nickname`), shared brute-force lockout, and `Authorization` stripping before forwarding upstream.
- **Basic Auth (`-auth` / `QTUN_AUTH`) and API Key Auth (`-api-key` / `QTUN_API_KEY`)**: mutually exclusive with each other and with `-wag-profile` per tunnel. API Key Auth supports `Authorization: Bearer <key>` and `X-API-Key: <key>` with multiple keys for zero-downtime rotation, evaluated across all keys via constant-time comparison. All auth schemes share the bounded sliding-window brute-force lockout (20 invalid attempts in 30s → 1-minute `429` lockout). After successful verification, `Authorization` and `X-API-Key` headers are stripped before forwarding upstream so edge secrets never leak to local services or their logs.
- **Path Allowlist (`-allow-path`)**: restricts access to explicit path prefixes (e.g., `/v1/` for vLLM, `/mcp` for MCP servers, `/webhook/` for n8n), enforcing segment boundaries and rejecting raw or percent-encoded `..` and `\` traversal sequences.
- **Host Header Rewriting (`-host-header`)**: validated against CR/LF, control characters, and malformed host syntax.

CertMagic On-Demand TLS issues certificates only for `QTUN_DOMAIN` and currently mounted subdomains. The metrics and health server (`/metrics`, `/healthz`, `/readyz`) binds to `127.0.0.1:9090` by default.

### 3.4 Agent-controlled tunnels (`qtun mcp`)

When an AI coding agent manages tunnels over MCP (`stdio`), security constraints are enforced strictly in Go code rather than in model instructions:
- **Loopback-only targeting**: `open_tunnel` accepts only a numeric TCP port (no hostname/IP input) and always dials a validated loopback address (`127.0.0.1` or `::1`), preventing SSRF against LAN or cloud metadata services. Privileged ports (`<1024`) are blocked by default unless explicitly permitted by the human operator via `-allow-ports`.
- **Mandatory credentials or operator-approved WAG profiles & random subdomains**: every tunnel gets a cryptographically random `mcp-<hex>` subdomain and either high-entropy generated Basic Auth / Bearer credentials or an operator-allowlisted `-wag-profiles` WAG profile (`auth_mode: "wag"` is disabled by default). There is no option to open an unauthenticated tunnel, and `list_tunnels` omits raw secrets.
- **Bounded lifetime & concurrency**: tunnels auto-expire via `context.WithTimeout` (capped by operator `-max-ttl`, default `1h`), active count is capped by `-max-tunnels` (default `3`), and all tunnels terminate immediately when the MCP stdio session closes.
- **Protocol isolation**: all logs in MCP mode go to `os.Stderr`, and the `qtunnel` server binary does not import `github.com/modelcontextprotocol/go-sdk`.

### 3.5 Offline operational analysis (`insight`)

`qtun insight` and `qtunnel insight` operate completely out of the traffic path:
- **Two-stage prompt-injection defense**: a deterministic Go pre-aggregator parses structured JSON logs and strips all raw attacker-controlled text (`User-Agent`, arbitrary paths, error strings, WAG `nickname`). Only strictly validated IP addresses, DNS subdomain labels, sanitized compound `wag_principal` identifiers, timestamps, enum labels, and integer counters enter the telemetry JSON sent to the model.
- **Read-only, zero tools**: requests to OpenAI-compatible `/v1/chat/completions` include no `tools` or `functions`; access enforcement remains exclusively in deterministic edge rules.
- **Loopback LLM by default**: non-loopback `-llm-url` endpoints are refused unless `-allow-remote-llm` is passed explicitly, preventing accidental transmission of security logs to external cloud APIs. `-no-llm` and `-json` modes require no LLM at all.

## 4. Accepted risks

`ML-KEM` depends on lattice hardness assumptions that are newer than classical elliptic-curve assumptions. Because `X25519MLKEM768` is a hybrid key exchange, connection confidentiality still holds under classical `X25519` if a weakness is found in `ML-KEM`.

Transport encryption only protects data in transit. If either the edge server host or the agent host is compromised, plaintext traffic passing through that machine is exposed.

Running the agent with `-insecure` skips server authentication and allows an active MITM on `:4443`. Do not enable `-insecure` outside local development.

## 5. Reporting vulnerabilities

If you find a security vulnerability, do not open a public issue. Contact the maintainers privately.
