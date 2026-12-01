"""/audit <host> — a combined passive security-posture report.

Chains several passive checks into one graded summary:
  • DNS resolution (A records)
  • TLS certificate (protocol, expiry, self-signed)
  • HTTP security headers

All passive (public data / standard connections, like /headers and /tls), so
no scope gate. Produces a letter grade so you get an at-a-glance read.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl

import dns.resolver
import httpx
from telegram import Update
from telegram.ext import ContextTypes

from .common import code_block, require_args, restricted
from .osint import SECURITY_HEADERS
from .tls import _fetch_cert


def _grade(score: int) -> str:
    score = max(0, min(100, score))
    for cutoff, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= cutoff:
            return letter
    return "F"


async def _dns_a(host: str) -> list[str]:
    def _resolve() -> list[str]:
        try:
            return [r.to_text() for r in dns.resolver.resolve(host, "A")]
        except Exception:  # noqa: BLE001
            return []
    return await asyncio.to_thread(_resolve)


async def _tls_summary(host: str, port: int = 443) -> dict:
    def _get() -> dict:
        try:
            cert, proto, cipher = _fetch_cert(host, port)
        except (socket.gaierror, socket.timeout, ConnectionError, ssl.SSLError, OSError) as exc:
            return {"ok": False, "error": str(exc)}
        now = dt.datetime.now(dt.timezone.utc)
        days = (cert.not_valid_after_utc - now).days
        return {
            "ok": True,
            "protocol": proto,
            "days": days,
            "until": f"{cert.not_valid_after_utc:%Y-%m-%d}",
            "self_signed": cert.issuer == cert.subject,
        }
    return await asyncio.to_thread(_get)


async def _http_headers(host: str) -> dict:
    url = f"https://{host}"
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
            resp = await client.get(url)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
    present = {k.lower() for k in resp.headers}
    missing = [h for h in SECURITY_HEADERS if h.lower() not in present]
    return {
        "ok": True,
        "status": resp.status_code,
        "server": resp.headers.get("server", ""),
        "missing": missing,
        "present_count": len(SECURITY_HEADERS) - len(missing),
    }


@restricted
@require_args(1, "Usage: /audit <host>\nExample: /audit example.com")
async def audit(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    host = context.args[0].strip().replace("https://", "").replace("http://", "").rstrip("/")
    msg = await update.effective_message.reply_text(f"🧮 Auditing {host} (DNS + TLS + headers) …")

    dns_res, tls_res, http_res = await asyncio.gather(
        _dns_a(host), _tls_summary(host), _http_headers(host)
    )

    score = 100
    lines = [f"Security audit — {host}", "=" * 40, ""]

    # --- DNS ---
    lines.append("DNS")
    if dns_res:
        lines.append(f"  A records: {', '.join(dns_res[:5])}")
    else:
        lines.append("  ⚠️ No A records resolved")
    lines.append("")

    # --- TLS ---
    lines.append("TLS certificate")
    if tls_res.get("ok"):
        lines.append(f"  Protocol : {tls_res['protocol']}")
        lines.append(f"  Expires  : {tls_res['until']} ({tls_res['days']} days)")
        if tls_res["days"] < 0:
            lines.append("  Status   : 🔴 EXPIRED")
            score -= 40
        elif tls_res["days"] <= 14:
            lines.append("  Status   : 🟠 expiring very soon")
            score -= 15
        else:
            lines.append("  Status   : 🟢 valid")
        if tls_res["self_signed"]:
            lines.append("  ⚠️ self-signed certificate")
            score -= 20
        # Penalize legacy protocols
        if tls_res["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            lines.append(f"  ⚠️ legacy protocol: {tls_res['protocol']}")
            score -= 15
    else:
        lines.append(f"  🔴 TLS failed: {tls_res.get('error', 'unreachable')}")
        score -= 25
    lines.append("")

    # --- HTTP headers ---
    lines.append("HTTP security headers")
    if http_res.get("ok"):
        lines.append(f"  HTTP {http_res['status']}"
                     + (f"  ({http_res['server']})" if http_res['server'] else ""))
        lines.append(f"  Present  : {http_res['present_count']}/{len(SECURITY_HEADERS)}")
        if http_res["missing"]:
            lines.append("  Missing  :")
            for h in http_res["missing"]:
                lines.append(f"    ❌ {h}")
            score -= 8 * len(http_res["missing"])
        else:
            lines.append("  🟢 all key security headers present")
    else:
        lines.append(f"  🔴 HTTP(S) failed: {http_res.get('error', 'unreachable')}")
        score -= 15
    lines.append("")

    # --- Grade ---
    score = max(0, min(100, score))
    grade = _grade(score)
    emoji = {"A": "🟢", "B": "🟢", "C": "🟠", "D": "🟠", "F": "🔴"}[grade]
    lines.append("=" * 40)
    lines.append(f"Overall: {emoji} {grade}  ({score}/100)")

    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")
