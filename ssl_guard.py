#!/usr/bin/env python3
"""ssl-guard - TLS Certificate Expiry & HTTP Security Header Auditor."""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SECURITY_HEADERS = {
    "strict-transport-security": 25,
    "content-security-policy": 25,
    "x-content-type-options": 15,
    "x-frame-options": 15,
    "referrer-policy": 10,
    "permissions-policy": 10,
}

GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 65:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def check_tls(domain: str, port: int = 443, timeout: int = 8) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            tls_version = ssock.version()

    not_after_raw = cert.get("notAfter", "")
    expires_at = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (expires_at - datetime.now(timezone.utc)).days

    issuer_parts = dict(item[0] for item in cert.get("issuer", []))
    issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown"

    return {
        "valid": True,
        "days_left": days_left,
        "expires_at": expires_at.strftime("%Y-%m-%d"),
        "issuer": issuer,
        "tls_version": tls_version,
    }


def check_security_headers(domain: str, timeout: int = 8) -> dict:
    url = f"https://{domain}"
    req = urllib.request.Request(url, headers={"User-Agent": "ssl-guard/1.0"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            status = resp.status
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()}
        status = exc.code

    score = 0
    present = []
    missing = []
    for header, weight in SECURITY_HEADERS.items():
        if header in headers:
            score += weight
            present.append(header)
        else:
            missing.append(header)

    return {
        "http_status": status,
        "score": score,
        "grade": score_to_grade(score),
        "present": present,
        "missing": missing,
    }


def inspect_domain(domain: str, port: int = 443, timeout: int = 8) -> dict:
    result: dict = {"domain": domain, "port": port, "error": None}
    try:
        result["tls"] = check_tls(domain, port=port, timeout=timeout)
    except Exception as exc:
        result["tls"] = {"valid": False, "days_left": -1, "expires_at": "-", "issuer": "-", "tls_version": "-"}
        result["error"] = f"TLS: {exc}"

    try:
        result["headers"] = check_security_headers(domain, timeout=timeout)
    except Exception as exc:
        result["headers"] = {"http_status": 0, "score": 0, "grade": "F", "present": [], "missing": list(SECURITY_HEADERS)}
        result["error"] = f"{result['error']}; HTTP: {exc}" if result["error"] else f"HTTP: {exc}"

    return result


def send_discord_alert(webhook_url: str, alerts: list[str]) -> None:
    if not webhook_url or "DEINE_ID" in webhook_url or not alerts:
        return
    payload = {
        "embeds": [
            {
                "title": f"ssl-guard Warnung ({len(alerts)} Problem(e))",
                "description": "\n".join(f"- {a}" for a in alerts)[:4000],
                "color": 0xF59E0B,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "footer": {"text": "ssl-guard"},
            }
        ]
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "ssl-guard/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8):
        pass


def print_table(results: list[dict]) -> None:
    header = f"{'DOMAIN':<28} {'TLS':<8} {'DAYS':<6} {'EXPIRES':<12} {'GRADE':<6} {'SCORE':<6} {'ISSUER'}"
    print(header)
    print("-" * len(header))
    for r in results:
        tls = r["tls"]
        hdr = r["headers"]
        days = str(tls["days_left"]) if tls["valid"] else "ERR"
        print(
            f"{r['domain']:<28} {str(tls['tls_version']):<8} {days:<6} "
            f"{tls['expires_at']:<12} {hdr['grade']:<6} {hdr['score']:<6} {tls['issuer']}"
        )
        if r["error"]:
            print(f"  ! Fehler: {r['error']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="ssl-guard: TLS & Security Header Auditor")
    parser.add_argument("--config", default="domains.json", help="Pfad zur JSON-Config")
    parser.add_argument("--domain", action="append", help="Einzelne Domain prüfen (mehrfach nutzbar)")
    parser.add_argument("--warn-days", type=int, default=None, help="Warnschwelle in Tagen")
    parser.add_argument("--min-grade", choices=GRADE_ORDER, default=None, help="Minimal akzeptierter Header-Grade")
    parser.add_argument("--json", action="store_true", help="Ergebnis als JSON ausgeben")
    args = parser.parse_args()

    cfg = {"warn_days": 14, "min_grade": "C", "discord_webhook_url": "", "domains": []}
    if not args.domain and Path(args.config).exists():
        cfg.update(json.loads(Path(args.config).read_text(encoding="utf-8")))

    domains = args.domain if args.domain else cfg.get("domains", [])
    warn_days = args.warn_days if args.warn_days is not None else int(cfg.get("warn_days", 14))
    min_grade = args.min_grade or cfg.get("min_grade", "C")
    webhook = os.getenv("DISCORD_WEBHOOK_URL") or cfg.get("discord_webhook_url", "")

    if not domains:
        print("Keine Domains angegeben (--domain oder domains.json).", file=sys.stderr)
        return 1

    results = [inspect_domain(d) for d in domains]
    alerts: list[str] = []

    for r in results:
        tls = r["tls"]
        hdr = r["headers"]
        if not tls["valid"]:
            alerts.append(f"**{r['domain']}**: TLS ungültig ({r['error']})")
        elif tls["days_left"] <= warn_days:
            alerts.append(f"**{r['domain']}**: Zertifikat läuft in {tls['days_left']} Tagen ab ({tls['expires_at']})")
        if GRADE_ORDER.index(hdr["grade"]) < GRADE_ORDER.index(min_grade):
            alerts.append(f"**{r['domain']}**: Security-Header Grade {hdr['grade']} (fehlt: {', '.join(hdr['missing'])})")

    if args.json:
        print(json.dumps({"results": results, "alerts": alerts}, indent=2))
    else:
        print_table(results)

    if alerts and webhook:
        try:
            send_discord_alert(webhook, alerts)
        except Exception as exc:
            print(f"[WARN] Discord-Alert fehlgeschlagen: {exc}", file=sys.stderr)

    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
