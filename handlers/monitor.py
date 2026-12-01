"""Background monitoring — the bot proactively alerts you.

  /watch cert <host[:port]>   Alert when the TLS cert is expiring/expired (passive)
  /watch ports <host>         Alert when open ports change (ACTIVE — scope-gated)
  /watches                    List your active watches
  /unwatch <id>               Remove a watch

A single repeating job (every MONITOR_INTERVAL_MIN minutes) walks all watches,
compares against the last-known snapshot, and messages you on change.
"""
from __future__ import annotations

import asyncio
import logging

from telegram import Update
from telegram.ext import ContextTypes

import store
from scope import load_scope, is_in_scope
from .common import require_args, restricted
from .recon import scan_open_ports
from .tls import get_cert_expiry

log = logging.getLogger("secbot")

CERT_ALERT_DAYS = 30


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
@restricted
@require_args(2, "Usage:\n  /watch cert <host[:port]>\n  /watch ports <host>\n\n"
                 "cert  = alert on cert expiry (passive)\n"
                 "ports = alert on open-port changes (target must be in scope.yaml)")
async def watch(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    kind = context.args[0].lower()
    target = context.args[1].strip()
    chat_id = update.effective_chat.id

    if kind == "cert":
        host, port = _split_host_port(target, 443)
        try:
            days, until = await asyncio.to_thread(get_cert_expiry, host, port)
        except Exception as exc:  # noqa: BLE001
            await update.effective_message.reply_text(f"Couldn't reach {host}:{port} — {exc}")
            return
        wid = store.add_watch(chat_id, "cert", target,
                              {"last_days": days, "alerted": days <= CERT_ALERT_DAYS})
        await update.effective_message.reply_text(
            f"✅ Watching cert for {target} (expires {until}, {days} days). "
            f"I'll alert you at ≤{CERT_ALERT_DAYS} days. Watch id: {wid}"
        )

    elif kind == "ports":
        host, _ = _split_host_port(target, 0)
        # ACTIVE monitoring → must be authorized.
        allowed, reason = is_in_scope(host, load_scope())
        if not allowed:
            await update.effective_message.reply_text(
                f"⛔ '{host}' is not in scope. Add it to scope.yaml before watching its ports.\n{reason}"
            )
            return
        open_ports = await scan_open_ports(host)
        wid = store.add_watch(chat_id, "ports", target, {"open": open_ports})
        await update.effective_message.reply_text(
            f"✅ Watching ports for {target}. Baseline open: "
            f"{', '.join(map(str, open_ports)) or '(none)'}. "
            f"I'll alert on changes. Watch id: {wid}"
        )
    else:
        await update.effective_message.reply_text("First argument must be 'cert' or 'ports'.")


@restricted
async def watches(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    items = store.list_watches(update.effective_chat.id)
    if not items:
        await update.effective_message.reply_text("No active watches. Add one with /watch.")
        return
    lines = ["Your watches:"]
    for w in items:
        if w["kind"] == "cert":
            detail = f"{w['state'].get('last_days', '?')} days left"
        else:
            detail = f"{len(w['state'].get('open', []))} open ports"
        lines.append(f"  {w['id']}  [{w['kind']}]  {w['target']}  — {detail}")
    await update.effective_message.reply_text("\n".join(lines))


@restricted
@require_args(1, "Usage: /unwatch <id>  (see /watches)")
async def unwatch(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    wid = context.args[0].strip()
    if store.remove_watch(wid, update.effective_chat.id):
        await update.effective_message.reply_text(f"🗑️ Removed watch {wid}.")
    else:
        await update.effective_message.reply_text(f"No watch '{wid}' found for this chat.")


# --------------------------------------------------------------------------- #
# The periodic job (registered in bot.py)
# --------------------------------------------------------------------------- #
async def check_watches(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Walk every watch, compare to last snapshot, alert on change."""
    for w in store.list_watches():
        try:
            if w["kind"] == "cert":
                await _check_cert(context, w)
            elif w["kind"] == "ports":
                await _check_ports(context, w)
        except Exception:  # noqa: BLE001 — one bad watch must not stop the rest
            log.exception("watch %s failed", w.get("id"))


async def _check_cert(context: ContextTypes.DEFAULT_TYPE, w: dict) -> None:
    host, port = _split_host_port(w["target"], 443)
    days, until = await asyncio.to_thread(get_cert_expiry, host, port)
    state = w["state"]
    already = state.get("alerted", False)

    if days < 0 and not already:
        await _alert(context, w, f"🔴 Cert for {w['target']} is EXPIRED (as of {until}).")
        state["alerted"] = True
    elif 0 <= days <= CERT_ALERT_DAYS and not already:
        await _alert(context, w, f"🟠 Cert for {w['target']} expires in {days} days ({until}).")
        state["alerted"] = True
    elif days > CERT_ALERT_DAYS and already:
        # Renewed — reset so we alert again next cycle.
        await _alert(context, w, f"🟢 Cert for {w['target']} renewed — now {days} days left ({until}).")
        state["alerted"] = False

    state["last_days"] = days
    store.update_state(w["id"], state)


async def _check_ports(context: ContextTypes.DEFAULT_TYPE, w: dict) -> None:
    host, _ = _split_host_port(w["target"], 0)
    # Re-verify authorization every cycle in case scope.yaml changed.
    if not is_in_scope(host, load_scope())[0]:
        log.warning("watch %s skipped — %s no longer in scope", w["id"], host)
        return

    old = set(w["state"].get("open", []))
    new = set(await scan_open_ports(host))
    if new != old:
        added = sorted(new - old)
        removed = sorted(old - new)
        parts = []
        if added:
            parts.append(f"🆕 newly open: {', '.join(map(str, added))}")
        if removed:
            parts.append(f"➖ now closed: {', '.join(map(str, removed))}")
        await _alert(context, w, f"⚠️ Port change on {w['target']}\n" + "\n".join(parts))
        store.update_state(w["id"], {"open": sorted(new)})


async def _alert(context: ContextTypes.DEFAULT_TYPE, w: dict, text: str) -> None:
    try:
        await context.bot.send_message(chat_id=w["chat_id"], text=text)
    except Exception:  # noqa: BLE001
        log.exception("failed to send alert for watch %s", w["id"])


def _split_host_port(value: str, default_port: int) -> tuple[str, int]:
    value = value.replace("https://", "").replace("http://", "").rstrip("/")
    if ":" in value:
        host, _, port_s = value.partition(":")
        return host, int(port_s) if port_s.isdigit() else default_port
    return value, default_port
