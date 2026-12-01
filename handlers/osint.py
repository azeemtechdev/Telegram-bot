"""Passive OSINT commands — all use PUBLIC data, so no scope check needed.

  /dns <domain>      DNS records (A, AAAA, MX, NS, TXT)
  /whois <domain>    WHOIS registration info
  /headers <url>     HTTP response headers + a quick security-header check
"""
from __future__ import annotations

import asyncio

import dns.resolver
import httpx
import whois
from telegram import Update
from telegram.ext import ContextTypes

from .common import code_block, require_args, restricted

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]


@restricted
@require_args(1, "Usage: /dns <domain>\nExample: /dns example.com")
async def dns_lookup(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    domain = context.args[0].strip()
    msg = await update.effective_message.reply_text(f"🔎 Resolving DNS for {domain} …")

    def _resolve() -> str:
        lines = [f"DNS records for {domain}", "=" * 40]
        for rtype in RECORD_TYPES:
            try:
                answers = dns.resolver.resolve(domain, rtype)
                for rdata in answers:
                    lines.append(f"{rtype:<6} {rdata.to_text()}")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass
            except Exception as exc:  # noqa: BLE001
                lines.append(f"{rtype:<6} (error: {exc})")
        return "\n".join(lines) if len(lines) > 2 else f"No records found for {domain}"

    result = await asyncio.to_thread(_resolve)
    await msg.edit_text(code_block(result), parse_mode="Markdown")


@restricted
@require_args(1, "Usage: /whois <domain>\nExample: /whois example.com")
async def whois_lookup(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    domain = context.args[0].strip()
    msg = await update.effective_message.reply_text(f"🔎 WHOIS for {domain} …")

    def _whois() -> str:
        try:
            w = whois.whois(domain)
        except Exception as exc:  # noqa: BLE001
            return f"WHOIS failed: {exc}"
        fields = ["domain_name", "registrar", "creation_date", "expiration_date",
                  "updated_date", "name_servers", "emails", "org", "country"]
        lines = [f"WHOIS for {domain}", "=" * 40]
        for f in fields:
            val = w.get(f)
            if val:
                if isinstance(val, list):
                    val = ", ".join(str(v) for v in val[:5])
                lines.append(f"{f:<16}: {val}")
        return "\n".join(lines)

    result = await asyncio.to_thread(_whois)
    await msg.edit_text(code_block(result), parse_mode="Markdown")


@restricted
@require_args(1, "Usage: /headers <url>\nExample: /headers https://example.com")
async def headers_check(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    url = context.args[0].strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    msg = await update.effective_message.reply_text(f"🔎 Fetching headers for {url} …")

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
            resp = await client.get(url)
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    lines = [f"{url}  ->  HTTP {resp.status_code}", "=" * 40]
    for k, v in resp.headers.items():
        lines.append(f"{k}: {v}")

    lines.append("")
    lines.append("Security header check:")
    present = {k.lower() for k in resp.headers}
    for h in SECURITY_HEADERS:
        mark = "✅" if h.lower() in present else "❌ MISSING"
        lines.append(f"  {mark}  {h}")

    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")


@restricted
@require_args(1, "Usage: /subs <domain>\nExample: /subs example.com")
async def subdomains(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Enumerate subdomains from Certificate Transparency logs (crt.sh)."""
    domain = context.args[0].strip().lower().lstrip("*.")
    msg = await update.effective_message.reply_text(f"🔎 Enumerating subdomains of {domain} via CT logs …")

    url = "https://crt.sh/"
    try:
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
            resp = await client.get(url, params={"q": f"%.{domain}", "output": "json"})
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"crt.sh request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code != 200:
        await msg.edit_text(code_block(f"crt.sh returned HTTP {resp.status_code} (it can be slow — retry)."), parse_mode="Markdown")
        return

    try:
        entries = resp.json()
    except Exception:  # noqa: BLE001
        await msg.edit_text(code_block("crt.sh returned no parseable data (retry shortly)."), parse_mode="Markdown")
        return

    found: set[str] = set()
    for entry in entries:
        name_value = entry.get("name_value", "")
        for name in name_value.splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and name:
                found.add(name)

    if not found:
        await msg.edit_text(code_block(f"No subdomains found for {domain} in CT logs."), parse_mode="Markdown")
        return

    subs = sorted(found)
    header = f"Subdomains of {domain} ({len(subs)} unique, from CT logs)\n{'=' * 40}"
    body = "\n".join(subs)
    await msg.edit_text(code_block(f"{header}\n{body}"), parse_mode="Markdown")
