# Architecture and capabilities (PostQ-Tunnel)

PostQ-Tunnel (`qtun`) replaces a `Caddy + OpenSSH` setup or hosted tunneling tools like ngrok with two standalone Go binaries.

## Transport and OS isolation

Traffic between the local agent and the VPS gateway runs over TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`, based on `ML-KEM`). This protects captured ciphertext against "Store Now, Decrypt Later" attacks, where an observer records traffic today to decrypt it later on a quantum computer.

OpenSSH reverse tunnels need shell accounts on the VPS. PostQ-Tunnel multiplexes streams inside the application process instead, so connecting agents never receive OS or shell access on the server.

## Multiplexing and routing

1. The agent keeps one persistent TLS connection open to the gateway and multiplexes incoming HTTP requests as Yamux streams (similar to HTTP/2), even when thousands of clients hit the subdomain concurrently. That avoids per-request TLS handshakes and lowers memory overhead.
2. Active tunnels live in an in-memory Go map on the proxy server, so registering or removing a subdomain needs no shell scripts or Docker API calls.
3. Both the server and the agent ship as single static binaries without Docker, Python, or Node.js dependencies.

## Team access controls and reliability

When opening a tunnel, the agent can ask the server to drop HTTP requests coming from outside a corporate VPN CIDR range. Filtering runs at the L7 edge proxy before any bytes are forwarded to the local machine.

You can also enable Basic Auth directly from the CLI with `--auth "user:pass"`, backed by `ConstantTimeCompare` to avoid timing leaks.

For unattended machines, the agent reconnects automatically with exponential backoff (`1.. 2.. 4.. 30` seconds) whenever the network drops. The proxy layer also includes middleware hooks for future GitHub or Google OAuth/OIDC login.
