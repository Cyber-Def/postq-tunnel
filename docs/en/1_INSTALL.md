# Setup and installation guide (PostQ-Tunnel)

## 0. Infrastructure requirements
- Go 1.27 or newer (required for native `crypto/mlkem` and `crypto/mldsa` post-quantum cryptography).
- A public VPS with a dedicated public IP address (such as an Ubuntu or Debian VM).
- A domain name (for example, `tunnels.yourdomain.com`) with an A record pointing to the VPS IP, plus a wildcard DNS record `*.tunnels.yourdomain.com` so tunnels can claim subdomains dynamically (for example, `vllm.tunnels.yourdomain.com`).

## 1. Compiling binaries
PostQ-Tunnel compiles into two standalone Go binaries with no external runtime dependencies. From the project root, run:

```bash
# Build both binaries into bin/ (qtun and qtunnel)
make build

# Or build directly with Go
go build -o bin/ ./cmd/...
```

Note: The official Go MCP SDK is linked only into `qtun` (for `qtun mcp`). The edge server binary `qtunnel` stays minimal and does not import it.

## 2. VPS configuration (public gateway)
Copy the `qtunnel` binary to your server. It terminates public HTTPS traffic, enforces per-tunnel edge policies, and obtains Let's Encrypt certificates automatically on demand.

Export the required environment variables and start the process (running under `systemd` or Docker is recommended):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com"          # Required for Let's Encrypt certificates
export QTUN_TOKEN="replace-with-strong-random-token" # Required in production for agent auth
export QTUN_MAX_RESPONSE_TIMEOUT="10m"            # Optional ceiling for agent -response-timeout
# Optional: enable Workload Authorization Grant (WAG) edge gateway (see deploy/wag.example.json)
# export QTUN_WAG_CONFIG="/etc/qtunnel/wag.json"

# Binding ports 80 and 443 typically requires root privileges or CAP_NET_BIND_SERVICE.
sudo -E ./qtunnel
```

Open these ports in the VPS firewall (UFW or iptables):
- `80` and `443`: public HTTP and HTTPS traffic for API clients, MCP clients, browsers, and webhooks.
- `4443`: PQC TLS 1.3 (`X25519MLKEM768`) control plane reserved for `qtun` agents.
- `9090`: Prometheus `/metrics`, `/healthz`, and `/readyz` (bound to `127.0.0.1:9090` by default; keep private).

## 3. Running the agent locally (workstation / GPU server)
Run `qtun` on the machine hosting your local services (vLLM, MCP server, web app, or automation engine):

Expose a local vLLM OpenAI-compatible API with Bearer API key auth, `/v1/` path restriction, and GPU concurrency caps:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_API_KEY="sk-your-generated-api-key"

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

Expose an internal browser dashboard with Basic Auth and corporate VPN IP whitelist:
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
export QTUN_AUTH="admin:supersecret"

./qtun \
  -server tunnels.yourdomain.com:4443 \
  -sub admin-ui \
  -local 127.0.0.1:8081 \
  -allow-ip "192.168.1.0/24"
```

## 4. Configuring `qtun mcp` for AI coding agents
Add `qtun mcp` to your MCP client configuration (Claude Code, Cursor, Codex CLI) so the agent can spin up temporary, auth-protected localhost previews on demand:

```json
{
  "mcpServers": {
    "postq-tunnel": {
      "command": "/usr/local/bin/qtun",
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

To let coding agents also open WAG-protected tunnels (`auth_mode: "wag"`), pass `-wag-profiles "anthropic,claude-tag"` (or set `QTUN_MCP_WAG_PROFILES`) with the subset of server-registered WAG profiles you approve.
