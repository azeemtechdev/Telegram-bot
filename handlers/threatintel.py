"""Threat-intelligence lookups — all query PUBLIC APIs, so no scope needed.

  /vt <hash|ip|domain>   VirusTotal reputation        (needs VIRUSTOTAL_API_KEY)
  /shodan <ip>           Shodan host info             (needs SHODAN_API_KEY)
  /abuseip <ip>          AbuseIPDB reputation         (needs ABUSEIPDB_API_KEY)
  /cve <CVE-ID>          NVD CVE details              (no key required)

Each command degrades gracefully: if its API key isn't configured, it tells
you which env var to set instead of crashing.
"""
from __future__ import annotations

import ipaddress
import re

import httpx
from telegram import Update
from telegram.ext import ContextTypes

import config
from .common import code_block, require_args, restricted

HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
TIMEOUT = 15


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _vt_verdict(stats: dict) -> str:
    mal = stats.get("malicious", 0)
    sus = stats.get("suspicious", 0)
    if mal:
        return f"🔴 MALICIOUS ({mal} engines)"
    if sus:
        return f"🟠 SUSPICIOUS ({sus} engines)"
    return "🟢 clean"


# --------------------------------------------------------------------------- #
# VirusTotal
# --------------------------------------------------------------------------- #
@restricted
@require_args(1, "Usage: /vt <hash|ip|domain>\nExample: /vt 44d88612fea8a8f36de82e1278abb02f")
async def virustotal(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not config.VIRUSTOTAL_API_KEY:
        await update.effective_message.reply_text(
            "VirusTotal not configured. Set VIRUSTOTAL_API_KEY in your .env."
        )
        return

    target = context.args[0].strip()
    if HASH_RE.match(target):
        endpoint, label = f"files/{target}", "File hash"
    elif _is_ip(target):
        endpoint, label = f"ip_addresses/{target}", "IP address"
    else:
        endpoint, label = f"domains/{target}", "Domain"

    msg = await update.effective_message.reply_text(f"🔎 VirusTotal: {target} …")
    url = f"https://www.virustotal.com/api/v3/{endpoint}"
    headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.get(url, headers=headers)
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code == 404:
        await msg.edit_text(code_block(f"{label} '{target}' not found in VirusTotal."), parse_mode="Markdown")
        return
    if resp.status_code != 200:
        await msg.edit_text(code_block(f"VirusTotal error {resp.status_code}: {resp.text[:200]}"), parse_mode="Markdown")
        return

    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    lines = [f"VirusTotal — {label}: {target}", "=" * 40, f"Verdict: {_vt_verdict(stats)}", ""]
    lines.append("Analysis stats:")
    for k in ("malicious", "suspicious", "harmless", "undetected"):
        lines.append(f"  {k:<12}: {stats.get(k, 0)}")

    if "meaningful_name" in attrs:
        lines.append(f"\nName: {attrs['meaningful_name']}")
    if "reputation" in attrs:
        lines.append(f"Reputation: {attrs['reputation']}")
    if "as_owner" in attrs:
        lines.append(f"AS owner: {attrs['as_owner']}")
    if "country" in attrs:
        lines.append(f"Country: {attrs['country']}")

    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")


# --------------------------------------------------------------------------- #
# Shodan
# --------------------------------------------------------------------------- #
@restricted
@require_args(1, "Usage: /shodan <ip>\nExample: /shodan 8.8.8.8")
async def shodan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not config.SHODAN_API_KEY:
        await update.effective_message.reply_text(
            "Shodan not configured. Set SHODAN_API_KEY in your .env."
        )
        return

    ip = context.args[0].strip()
    if not _is_ip(ip):
        await update.effective_message.reply_text("Shodan needs an IP address.")
        return

    msg = await update.effective_message.reply_text(f"🔎 Shodan: {ip} …")
    url = f"https://api.shodan.io/shodan/host/{ip}"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.get(url, params={"key": config.SHODAN_API_KEY})
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code == 404:
        await msg.edit_text(code_block(f"No Shodan information for {ip}."), parse_mode="Markdown")
        return
    if resp.status_code != 200:
        await msg.edit_text(code_block(f"Shodan error {resp.status_code}: {resp.text[:200]}"), parse_mode="Markdown")
        return

    d = resp.json()
    lines = [f"Shodan — {ip}", "=" * 40]
    for key, label in (("org", "Org"), ("isp", "ISP"), ("os", "OS"),
                       ("country_name", "Country"), ("city", "City")):
        if d.get(key):
            lines.append(f"{label:<10}: {d[key]}")
    if d.get("hostnames"):
        lines.append(f"{'Hostnames':<10}: {', '.join(d['hostnames'][:5])}")
    if d.get("ports"):
        lines.append(f"{'Open ports':<10}: {', '.join(str(p) for p in sorted(d['ports']))}")
    if d.get("vulns"):
        lines.append(f"\n⚠️ Vulns: {', '.join(sorted(d['vulns'])[:15])}")

    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")


# --------------------------------------------------------------------------- #
# AbuseIPDB
# --------------------------------------------------------------------------- #
@restricted
@require_args(1, "Usage: /abuseip <ip>\nExample: /abuseip 1.2.3.4")
async def abuseip(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not config.ABUSEIPDB_API_KEY:
        await update.effective_message.reply_text(
            "AbuseIPDB not configured. Set ABUSEIPDB_API_KEY in your .env."
        )
        return

    ip = context.args[0].strip()
    if not _is_ip(ip):
        await update.effective_message.reply_text("AbuseIPDB needs an IP address.")
        return

    msg = await update.effective_message.reply_text(f"🔎 AbuseIPDB: {ip} …")
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.get(url, headers=headers, params=params)
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code != 200:
        await msg.edit_text(code_block(f"AbuseIPDB error {resp.status_code}: {resp.text[:200]}"), parse_mode="Markdown")
        return

    d = resp.json().get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    flag = "🔴" if score >= 50 else ("🟠" if score >= 10 else "🟢")
    lines = [
        f"AbuseIPDB — {ip}", "=" * 40,
        f"Abuse confidence : {flag} {score}%",
        f"Total reports    : {d.get('totalReports', 0)}",
        f"Last reported    : {d.get('lastReportedAt', 'never')}",
        f"Country          : {d.get('countryCode', '?')}",
        f"ISP              : {d.get('isp', '?')}",
        f"Domain           : {d.get('domain', '?')}",
        f"Usage type       : {d.get('usageType', '?')}",
        f"Whitelisted      : {d.get('isWhitelisted', False)}",
    ]
    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")


# --------------------------------------------------------------------------- #
# NVD CVE (no API key required)
# --------------------------------------------------------------------------- #
@restricted
@require_args(1, "Usage: /cve <CVE-ID>\nExample: /cve CVE-2021-44228")
async def cve(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cve_id = context.args[0].strip().upper()
    if not CVE_RE.match(cve_id):
        await update.effective_message.reply_text("That doesn't look like a CVE ID (e.g. CVE-2021-44228).")
        return

    msg = await update.effective_message.reply_text(f"🔎 NVD: {cve_id} …")
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.get(url, params={"cveId": cve_id})
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code != 200:
        await msg.edit_text(code_block(f"NVD error {resp.status_code} (it rate-limits; retry shortly)."), parse_mode="Markdown")
        return

    vulns = resp.json().get("vulnerabilities", [])
    if not vulns:
        await msg.edit_text(code_block(f"{cve_id} not found in NVD."), parse_mode="Markdown")
        return

    item = vulns[0]["cve"]
    desc = next((d["value"] for d in item.get("descriptions", []) if d["lang"] == "en"), "(no description)")

    # CVSS — try v3.1, then v3.0, then v2
    metrics = item.get("metrics", {})
    score = severity = vector = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0]["cvssData"]
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or metrics[key][0].get("baseSeverity")
            vector = data.get("vectorString")
            break

    lines = [f"{cve_id}", "=" * 40]
    if score is not None:
        lines.append(f"CVSS: {score}  ({severity})")
    if vector:
        lines.append(f"Vector: {vector}")
    lines.append(f"Published: {item.get('published', '?')[:10]}")
    lines.append("")
    lines.append(desc)

    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")
