# PostQ-Tunnel security and threat model

## 1. System overview

PostQ-Tunnel has two binaries. The edge server (`qtunnel`) runs on a public host and terminates incoming HTTP/HTTPS requests. The agent (`qtun`) runs inside a private or local network, dials out to the edge server, and forwards incoming streams to a local HTTP service.

All control-plane and tunneled bytes between `qtun` and `qtunnel` run over TLS 1.3 using `X25519MLKEM768`.

## 2. Threat model

The design assumes four attacker profiles:
1. A passive network observer who records encrypted traffic between the agent and the server to decrypt it later with a quantum computer ("Store Now, Decrypt Later", or SNDL).
2. An active network attacker who can drop, alter, inject, delay, or attempt to downgrade packets between the agent and the server.
3. An internet client sending malformed HTTP requests, spoofed forwarding headers, or credential-stuffing traffic to the edge server.
4. An unauthenticated or malicious agent trying to claim subdomains, exhaust tunnel or stream slots, or flood handshakes on `:4443`.

## 3. Security properties and mitigations

### 3.1 Post-quantum cryptography and crypto hygiene

Control-plane TLS 1.3 connections accept only `X25519MLKEM768`, which pairs classical `X25519` with lattice-based `ML-KEM-768`. Classical-only curves are disabled, and both sides verify the negotiated curve after handshake via `ConnectionState().CurveID`.

Agents verify the server certificate against system roots by default (matching Let's Encrypt certificates managed by CertMagic in production) or against a custom PEM file supplied with `-ca-cert`. Disabling verification requires `-insecure` or `QTUN_INSECURE=true`, intended only for local testing.

Ephemeral key generation, key derivation, and memory zeroing are handled by Go's standard `crypto/tls` package. `SessionTicketsDisabled: true` turns off TLS 1.3 session ticket resumption on the control plane so each connection performs a fresh key exchange.

### 3.2 DoS and resource limits

Before running a TLS handshake, the server enforces a per-IP token bucket of `10` handshakes per second across at most `10,000` tracked IPs, along with a global cap of `64` concurrent in-flight handshakes.

`Registry` permits up to `100` active tunnels and `256` concurrent streams per tunnel. Yamux sessions set `MaxStreamWindowSize = 1MB`, `StreamCloseTimeout = 5m`, and `AcceptBacklog = 256`.

Handshake request and response decoders cap reads at `4KB` with `io.LimitReader`. Deadlines apply to TLS handshakes, JSON handshake messages, HTTP request headers, idle connections, and upstream response headers.

### 3.3 Access control and protocol checks

Agents authenticate during handshake with a shared token (`QTUN_TOKEN` or `-token`) checked via `subtle.ConstantTimeCompare`. When `QTUN_DOMAIN` is set, the server refuses to start without a token unless `-allow-unauthenticated` is passed explicitly.

Tunnels can restrict client IPs with `-allow-ip`. The proxy ignores `X-Forwarded-For` unless `RemoteAddr` matches a CIDR listed in `QTUN_TRUSTED_PROXIES`, so direct clients cannot spoof their source address.

Per-tunnel Basic Auth (`-auth` or `QTUN_AUTH`) checks both username and password with `subtle.ConstantTimeCompare`. After 20 failed credential attempts from one IP within 30 seconds, a bounded sliding-window limiter responds with `429 Too Many Requests` for 1 minute.

CertMagic On-Demand TLS issues certificates only for `QTUN_DOMAIN` and currently mounted subdomains. The metrics and health server (`/metrics`, `/healthz`, `/readyz`) binds to `127.0.0.1:9090` by default.

## 4. Accepted risks

`ML-KEM` depends on lattice hardness assumptions that are newer than classical elliptic-curve assumptions. Because `X25519MLKEM768` is a hybrid key exchange, connection confidentiality still holds under classical `X25519` if a weakness is found in `ML-KEM`.

Transport encryption only protects data in transit. If either the edge server host or the agent host is compromised, plaintext traffic passing through that machine is exposed.

Running the agent with `-insecure` skips server authentication and allows an active MITM on `:4443`. Do not enable `-insecure` outside local development.

## 5. Reporting vulnerabilities

If you find a security vulnerability, do not open a public issue. Contact the maintainers privately.
