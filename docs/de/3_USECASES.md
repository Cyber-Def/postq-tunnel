# Anwendungsfälle

## 1. Webhooks für lokale Automatisierung empfangen (n8n, Langflow)
Wenn n8n oder Langflow lokal läuft und externe Webhooks (etwa von Telegram) empfangen soll, schützt eine Kombination aus IP-Freigabe und Passwort die Weboberfläche vor öffentlichem Zugriff:
```bash
./qtun -sub n8n -local localhost:5678 -allow-ip "198.51.100.0/24" -auth "admin:superHardPass"
```
Unberechtigte Anfragen werden bereits am Gateway abgewiesen.

## 2. Unterwegs auf lokale LLMs zugreifen (Open WebUI)
Um von unterwegs privat auf ein lokal laufendes Llama-3-Modell auf dem Mac Studio zuzugreifen, ohne den Endpunkt für fremde Bots zu öffnen, starten Sie den Tunnel mit Basic Auth:
```bash
./qtun -sub mygpt -local localhost:3000 -auth "aimaster:secureai"
```

## 3. Temporärer Zugang zu einer internen Admin-Oberfläche
Über einen ausgehenden Tunnel erhalten externe Entwickler vorübergehend Zugriff auf interne HTTP-Staging-Dienste (z. B. pgAdmin oder Adminer auf `localhost:8081`), ohne dass eingehende Ports in der internen Firewall geöffnet werden müssen.

## 4. Frontend auf Mobilgeräten testen
Einen lokalen Entwicklungsserver auf `localhost:5173` können Sie direkt über das Mobilfunknetz in Safari oder Chrome testen. Sobald Sie `Ctrl+C` drücken, schließt der Client die Sitzung und der Server entfernt die Route sofort.
