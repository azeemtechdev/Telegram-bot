"""Breach / credential exposure checks (Have I Been Pwned).

  /pwnedpw <password>   Check if a password appears in known breaches.
                        Uses the k-anonymity range API — only the first 5 chars
                        of the SHA-1 hash leave your machine, never the password
                        or its full hash. FREE, no API key.

  /pwned <email>        Check if an email appears in known breaches.
                        Needs HIBP_API_KEY (HIBP's breach search is paid).

Security note: checking a password you actually use is a mild risk (you're
typing it into a chat). Prefer using this to test *candidate* or *suspected*
passwords, and delete the message afterwards.
"""
from __future__ import annotations

import hashlib

import httpx
from telegram import Update
from telegram.ext import ContextTypes

import config
from .common import code_block, require_args, restricted

TIMEOUT = 15
UA = {"User-Agent": "security-ops-bot"}


@restricted
@require_args(1, "Usage: /pwnedpw <password>\n(Only a hash prefix is sent — see /help.)")
async def pwned_password(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    # Re-join args in case the password contains spaces.
    password = " ".join(context.args)

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    msg = await update.effective_message.reply_text(
        "🔎 Checking Pwned Passwords (sending only a 5-char hash prefix) …"
    )

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA) as client:
            resp = await client.get(url, headers={"Add-Padding": "true"})
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code != 200:
        await msg.edit_text(code_block(f"HIBP error {resp.status_code}."), parse_mode="Markdown")
        return

    count = 0
    for line in resp.text.splitlines():
        hash_suffix, _, times = line.partition(":")
        if hash_suffix.strip().upper() == suffix:
            count = int(times.strip() or 0)
            break

    if count > 0:
        out = (f"🔴 PWNED\nThis password appears in {count:,} known breaches.\n"
               "Do NOT use it. Choose a unique, strong password.")
    else:
        out = "🟢 Not found in Pwned Passwords.\n(Absence here isn't a guarantee of safety.)"
    await msg.edit_text(code_block(out), parse_mode="Markdown")


@restricted
@require_args(1, "Usage: /pwned <email>\nExample: /pwned test@example.com")
async def pwned_email(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not config.HIBP_API_KEY:
        await update.effective_message.reply_text(
            "Email breach search needs HIBP_API_KEY in your .env.\n"
            "(HIBP's breach search is a paid API. The free /pwnedpw password "
            "check works without a key.)"
        )
        return

    email = context.args[0].strip()
    msg = await update.effective_message.reply_text(f"🔎 Checking breaches for {email} …")

    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
    headers = {**UA, "hibp-api-key": config.HIBP_API_KEY}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=headers) as client:
            resp = await client.get(url, params={"truncateResponse": "false"})
    except Exception as exc:  # noqa: BLE001
        await msg.edit_text(code_block(f"Request failed: {exc}"), parse_mode="Markdown")
        return

    if resp.status_code == 404:
        await msg.edit_text(code_block(f"🟢 {email} not found in any known breach."), parse_mode="Markdown")
        return
    if resp.status_code != 200:
        await msg.edit_text(code_block(f"HIBP error {resp.status_code}: {resp.text[:200]}"), parse_mode="Markdown")
        return

    breaches = resp.json()
    lines = [f"🔴 {email} — found in {len(breaches)} breach(es):", "=" * 40]
    for b in breaches[:30]:
        name = b.get("Name", "?")
        date = b.get("BreachDate", "?")
        data = ", ".join(b.get("DataClasses", [])[:6])
        lines.append(f"• {name} ({date})")
        if data:
            lines.append(f"    exposed: {data}")
    await msg.edit_text(code_block("\n".join(lines)), parse_mode="Markdown")
