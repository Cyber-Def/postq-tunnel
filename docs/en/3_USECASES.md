# Common use cases

## 1. Receiving webhooks on local automation tools (n8n, Langflow)
Suppose you run [n8n](https://n8n.io/) or Langflow on a local Mac Studio and need to receive external webhooks from Stripe or the Telegram Bot API. Exposing the raw dashboard port directly to the internet leaves the admin UI open to public scanners.

Combine an IP allowlist with Basic Auth at the edge:
```bash
# Allow UI access only from the corporate VPN, protected by a password:
./qtun -server yourvps.com:4443 -sub n8n -local localhost:5678 -allow-ip "198.51.100.0/24" -auth "admin:superHardPass"
```
Requests from outside the CIDR range or without valid credentials are rejected on the VPS before reaching your machine.

## 2. Remote access to a local LLM interface (Open WebUI / OpenClaw)
If you run Llama 3 locally through Ollama and Open WebUI, you may want to reach it from your phone over cellular data without letting random scanners burn GPU time on your endpoint.

Start the tunnel with Basic Auth enabled:
```bash
./qtun -sub mygpt -local localhost:3000 -auth "aimaster:secureai"
```
Opening `https://mygpt.tunnels...` on your phone prompts for credentials at the proxy, while traffic between the proxy and your home machine stays encrypted with post-quantum TLS.

## 3. Temporary access to an internal database admin UI
A staging database and its web admin UI (such as pgAdmin or Adminer on `localhost:8081`) often sit behind corporate NAT without a public IP. When an external engineer needs temporary access from home, run `qtun` from a host inside the office network:
```bash
./qtun -server tunnels.yourdomain.com:4443 -sub testdb-ui -local localhost:8081 -auth "devops:secret"
```
The engineer opens `https://testdb-ui.tunnels...` in a browser with Basic Auth and PQC transport encryption, and no inbound firewall ports need to be opened on the corporate perimeter.

## 4. Testing a frontend build on mobile devices
When working on a React or Vite app on `localhost:5173`, you can test layout and animations on an iPad or phone over 4G without pushing a preview build to Vercel:
```bash
./qtun -sub preview -local localhost:5173
```
Press `Ctrl+C` when finished; the agent closes the session and the edge server unmounts the route immediately.
