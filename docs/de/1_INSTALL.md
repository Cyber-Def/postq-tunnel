# Installations- und Einrichtungsanleitung (PostQ-Tunnel)

## 0. Voraussetzungen
- Go 1.24 oder neuer (Go 1.26 empfohlen).
- Ein öffentlicher VPS mit eigener öffentlicher IP-Adresse (z. B. eine Ubuntu- oder Debian-VM).
- Eine Domain (z. B. `yourdomain.com`), die per A-Record auf die VPS-IP zeigt, sowie ein Wildcard-Eintrag `*.yourdomain.com` (oder CNAME), damit Tunnel dynamisch Subdomains wie `api.yourdomain.com` belegen können.

## 1. Binärdateien kompilieren
PostQ-Tunnel kommt ohne externe Laufzeitabhängigkeiten aus und besteht aus zwei Go-Binärdateien:

```bash
# Kompilieren des öffentlichen Edge-Servers (für den VPS)
go build -o qtunnel ./cmd/server/main.go

# Kompilieren des lokalen Client-Agenten (bleibt auf Ihrem PC/Mac)
go build -o qtun ./cmd/qtun/main.go
```

## 2. VPS konfigurieren (öffentliches Gateway)
Setzen Sie die Umgebungsvariablen und starten Sie den Dienst (am besten unter `systemd` oder `tmux`):
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com" 

# Achtung: Das Binden der öffentlichen Ports (80 und 443) erfordert Root-Rechte.
sudo -E ./qtunnel
```
Öffnen Sie folgende Ports in der Firewall des VPS:
- `80` und `443`: öffentliches HTTP und HTTPS.
- `4443`: PQC-TLS-Transport für die Verbindungen Ihrer Agenten.
- `9090`: optionaler Port für Prometheus-Metriken.

## 3. Tunnel lokal starten (PC oder Mac)
Lokale React-Anwendung freigeben:
```bash
./qtun -server YOUR_VPS_IP:4443 -sub react -local localhost:3000
```

Zugriff zusätzlich mit Basic Auth absichern:
```bash
./qtun -server YOUR_VPS_IP:4443 -sub my-dashboard -local localhost:8080 -auth "admin:supersecret"
```
