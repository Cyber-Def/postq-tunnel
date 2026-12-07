# Architektur und Funktionen (PostQ-Tunnel)

## Transportsicherheit und Server-Isolation
1. Der Datenverkehr nutzt hybride Post-Quanten-Kryptographie (`X25519MLKEM768`) über TLS 1.3 und schützt aufgezeichnete Verbindungen vor "Store Now, Decrypt Later"-Angriffen.
2. Im Gegensatz zu OpenSSH-Tunneln werden auf dem VPS keine Systembenutzer mit Shell-Zugriff benötigt. Die Weiterleitung läuft vollständig innerhalb des Proxy-Prozesses.

## Multiplexing und Routing
1. Yamux bündelt parallele HTTP-Anfragen als logische Streams über eine einzige stehende TLS-Verbindung (ähnlich wie HTTP/2), was Verbindungsaufbauzeiten und Speicherverbrauch senkt.
2. Aktive Subdomains werden direkt im Arbeitsspeicher des Proxys verwaltet.
3. Server und Client bestehen aus jeweils einer statischen Binärdatei und benötigen weder Docker noch Python.

## Zugriffskontrolle für Teams
Der Edge-Proxy kann Zugriffe anhand von IP- und CIDR-Listen auf das Firmen-VPN beschränken (Layer 7) oder lokale Oberflächen per CLI-Flag `--auth "user:pass"` mit Basic Auth schützen. Bei Verbindungsabbrüchen stellt der Client den Tunnel automatisch mit exponentiellem Backoff wieder her. Außerdem sind Middleware-Schnittstellen für künftige Logins über GitHub oder andere Identity-Provider vorbereitet.
