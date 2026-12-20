# ssl-guard

Zero-Dependency Python-Tool zur Überwachung von TLS-Zertifikaten und HTTP-Security-Headern (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) inklusive A+–F Bewertung und Discord-Alerts.

## Quick Start
```bash
# Einzelne Domains direkt prüfen
python3 ssl_guard.py --domain github.com --domain example.com

# Über Konfigurationsdatei (z. B. per systemd-Timer)
cp domains.example.json domains.json
python3 ssl_guard.py --config domains.json

# JSON-Ausgabe für Pipelines
python3 ssl_guard.py --domain github.com --json
```
