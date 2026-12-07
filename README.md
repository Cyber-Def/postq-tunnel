# PostQ-Tunnel
[![Go CI Build](https://github.com/Cyber-Def/postq-tunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/Cyber-Def/postq-tunnel/actions/workflows/ci.yml)

[Українська](docs/uk/1_INSTALL.md) | [English](docs/en/1_INSTALL.md) | [Deutsch](docs/de/1_INSTALL.md) | [中文](docs/zh/1_INSTALL.md) | [Русский](docs/ru/1_INSTALL.md)

`PostQ-Tunnel` is a quantum-resistant HTTP/HTTPS reverse proxy that exposes local services and automation webhooks to the internet. It compiles into two standalone Go binaries (`qtunnel` for the server and `qtun` for the client) and needs no Caddy, OpenSSH, or Python on the host.

## Overview

The control channel between the agent and the server requires `X25519MLKEM768` over TLS 1.3 (Go 1.24+) without classical curve fallback or session ticket resumption (`SessionTicketsDisabled: true`). This protects recorded traffic against Store-Now-Decrypt-Later decryption and blocks active curve-downgrade attempts.

Concurrent HTTP requests travel over one persistent connection through Yamux stream multiplexing. Each tunnel enforces its own access rules at the edge before traffic reaches the agent:
- Agents authenticate with a shared token (`QTUN_TOKEN`).
- Optional IP/CIDR allowlists filter requests at the server and only read `X-Forwarded-For` from explicitly trusted proxies.
- Optional Basic Auth uses constant-time credential checks and locks out IPs after repeated failed attempts in a sliding window.

In production, CertMagic obtains Let's Encrypt certificates on demand only for registered subdomains and reuses the managed certificate on the `:4443` control plane. Prometheus `/metrics`, `/healthz`, and `/readyz` endpoints listen on `127.0.0.1:9090` by default.

To limit resource exhaustion, the server checks protocol version `v1` during handshake, caps handshake payloads at 4KB, validates subdomain names as DNS labels, restricts new handshakes to 10/s per IP in a bounded token bucket (with at most 64 handshakes in flight), and caps capacity at 100 active tunnels and 256 concurrent streams per tunnel.

## Architecture

### Connection flow

```mermaid
sequenceDiagram
    participant User as 👤 End User (Browser)
    participant Edge as 🖥️ Edge Server (qtunnel)
    participant Agent as 🔌 Agent (qtun)
    participant Local as 💻 Local HTTP Service

    Agent->>Edge: Strict PQC TLS 1.3 Dial :4443 (X25519MLKEM768 + Cert Verification)
    Agent->>Edge: Yamux Handshake (version, token, subdomain, allow_cidrs, basic_auth)
    Edge-->>Agent: Handshake OK → subdomain & policy registered

    User->>Edge: HTTP/HTTPS Request (Host: myapp.domain.com)
    Edge->>Edge: Enforce IP Whitelist + Basic Auth + Lockout
    Edge->>Agent: Open Yamux stream for this request
    Agent->>Local: TCP Dial localhost:PORT
    Local-->>Agent: HTTP Response
    Agent-->>Edge: Stream response bytes
    Edge-->>User: HTTP Response
```

### Component overview

```mermaid
graph TB
    subgraph Internet
        U[👤 User]
    end

    subgraph "Edge Server (qtunnel)"
        EH["HTTP/HTTPS Proxy :8080 / :443<br/>ReverseProxy + IP Whitelist + BasicAuth"]
        EP["PQC Listener :4443<br/>Strict TLS 1.3 / X25519MLKEM768"]
        ER["Registry<br/>subdomain → Session + TunnelPolicy"]
        EM["Metrics 127.0.0.1:9090<br/>/healthz /readyz /metrics"]
        EH --> ER
        EP --> ER
    end

    subgraph "Agent Host (qtun)"
        AG["Agent<br/>yamux.Client"]
        LS["Local HTTP Service<br/>:3000 / :8080 / :5678"]
        AG --> LS
    end

    U -->|"HTTP / HTTPS"| EH
    AG -->|"PQC TLS + Yamux"| EP
    EH -.->|"Yamux Stream"| AG
```

### Security layers

```mermaid
graph LR
    C[Agent Connection] --> RL[Per-IP Token Bucket<br/>10 handshakes/s + cap]
    RL --> TLS[Strict TLS 1.3<br/>X25519MLKEM768 Only]
    TLS --> PV[Protocol Version<br/>Check v1]
    PV --> AUTH[Token Auth<br/>Constant-Time]
    AUTH --> SUB[Subdomain & CIDR<br/>Validation]
    SUB --> CAP[Tunnel Cap<br/>max 100]
    CAP --> REG[Registry + Policy]
    REG --> OK[✅ Tunnel Active]
```

## Getting started

### Build from source

```bash
# Build both binaries with embedded version info
make release

# Or build directly
go build -o qtun ./cmd/qtun/main.go
go build -o qtunnel ./cmd/server/main.go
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
./qtunnel
```

The server listens on three ports:
- `:80` and `:443`: automatic HTTPS with On-Demand Let's Encrypt certificates (CertMagic) for registered subdomains.
- `:4443`: PQC TLS agent control plane, reusing the CertMagic certificate unless custom `-tls-cert` and `-tls-key` files are given.
- `127.0.0.1:9090`: Prometheus metrics, `/healthz`, and `/readyz` endpoints (override with `-metrics-addr` or `QTUN_METRICS_ADDR`).

### Run the client agent

```bash
# Authenticate using environment variable (recommended so tokens stay out of process listings)
export QTUN_TOKEN="replace-with-strong-random-token"

# Expose local port 3000 as react-preview.tunnels.yourdomain.com
./qtun -server tunnels.yourdomain.com:4443 -sub react-preview -local localhost:3000

# Expose an internal web dashboard with IP whitelist (only VPN range allowed)
./qtun -server tunnels.yourdomain.com:4443 -sub internal-admin -local localhost:8081 -allow-ip 192.168.1.0/24

# Expose with Basic Auth (or pass QTUN_AUTH="user:secret")
./qtun -server tunnels.yourdomain.com:4443 -sub staging -local localhost:8080 -auth user:secret

# Local development against self-signed server certificate (or use -ca-cert /path/to/cert.pem)
./qtun -server localhost:4443 -sub dev -local localhost:3000 -insecure
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, accepted risks, and vulnerability disclosure policy.

| Layer | Mechanism |
|---|---|
| Transport | TLS 1.3 with `X25519MLKEM768` only (no classical fallback, no session tickets) and server certificate verification by default |
| Agent auth | Constant-time token verification (`QTUN_TOKEN` required in production) |
| Handshake | Protocol version check (`v1`) and 4KB payload cap on both request and response |
| Connection | Bounded per-IP token-bucket rate limit (10/s), 64 max concurrent handshakes, 100 max tunnels, 256 max streams per tunnel |
| Edge middleware | Per-tunnel IP/CIDR whitelist (trusted-proxy-only `X-Forwarded-For`) and Basic Auth with sliding-window lockout (20 failed attempts in 30s triggers a 1-minute lockout) |
| Subdomain | DNS-label validation (`a-z`, `0-9`, hyphens, up to 63 chars) and base domain suffix matching |
| Replay and downgrade | TLS 1.3 forward secrecy (`SessionTicketsDisabled: true`), post-handshake `CurveID` verification, and `ProtocolVersion` check |
