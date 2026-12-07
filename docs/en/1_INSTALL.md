# Setup and installation guide (PostQ-Tunnel)

## 0. Infrastructure requirements
- Go 1.24 or newer (Go 1.26 recommended).
- A public VPS with a dedicated public IP address (such as an Ubuntu or Debian VM).
- A domain name (for example, `yourdomain.com`) with an A record pointing to the VPS IP, plus a wildcard DNS record `*.yourdomain.com` (or CNAME) so tunnels can claim subdomains dynamically (for example, `api.yourdomain.com`).

## 1. Compiling binaries
PostQ-Tunnel compiles into two standalone Go binaries with no external runtime dependencies. From the project root, run:

```bash
# Build the public Edge Server (deployed to the VPS)
go build -o qtunnel ./cmd/server/main.go

# Build the local client agent (stays on your PC/Mac)
go build -o qtun ./cmd/qtun/main.go
```

## 2. VPS configuration (public gateway)
Copy the `qtunnel` binary to your server. It terminates public traffic and obtains TLS certificates automatically.

Export the required environment variables and start the process (running under `systemd` or `tmux` is recommended):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com" # Required for Let's Encrypt certificates
export QTUN_TOKEN="replace-with-strong-random-token" # Required in production for agent auth

# Note: Binding public ports (80 and 443) usually requires root privileges or CAP_NET_BIND_SERVICE.
sudo -E ./qtunnel
```
Open these ports in the VPS firewall (UFW or iptables):
- `80` and `443`: public HTTP and HTTPS traffic for browsers and webhook callers.
- `4443`: PQC TLS transport reserved for `qtun` agent connections.
- `9090`: optional Prometheus metrics endpoint (`/metrics`).

## 3. Running the tunnel locally (your PC or Mac)
Run the agent on the machine where your local services listen.

Expose a local React development server on a public subdomain:
```bash
./qtun -server YOUR_VPS_IP:4443 -sub react -local localhost:3000
```
The service is then reachable at `https://react.tunnels.yourdomain.com`.

Add HTTP Basic Auth protection:
```bash
./qtun -server YOUR_VPS_IP:4443 -sub internal-api -local localhost:8080 -auth "admin:supersecret"
```

Restrict access to corporate VPN CIDR ranges (for an internal HTTP admin UI such as pgAdmin or Adminer):
```bash
export QTUN_TOKEN="replace-with-strong-random-token"
./qtun -server tunnels.yourdomain.com:4443 -sub admin-ui -local localhost:8081 -allow-ip "192.168.1.0/24"
```
