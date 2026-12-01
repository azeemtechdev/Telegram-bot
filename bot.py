"""Security Ops Telegram bot — entry point.

Run with:  python bot.py
(after copying .env.example -> .env and filling in TELEGRAM_BOT_TOKEN)
"""
from __future__ import annotations

import logging
from pathlib import Path

from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

import config
from handlers import audit, breach, monitor, osint, recon, threatintel, tls
from handlers.common import restricted

# --- Logging: to console and to logs/bot.log ---
Path("logs").mkdir(exist_ok=True)
logging.basicConfig(
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    level=logging.INFO,
    handlers=[logging.StreamHandler(), logging.FileHandler("logs/bot.log")],
)
# Quiet the very chatty HTTP library.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("secbot")

HELP_TEXT = (
    "*Security Ops Bot*\n\n"
    "*Passive OSINT* (public data, no scope needed):\n"
    "  /dns <domain> — DNS records\n"
    "  /whois <domain> — registration info\n"
    "  /headers <url> — HTTP + security-header check\n"
    "  /subs <domain> — subdomain enum (CT logs)\n"
    "  /tls <host\\[:port]> — TLS cert inspection\n"
    "  /audit <host> — combined posture report (graded)\n\n"
    "*Threat intel* (public APIs, no scope needed):\n"
    "  /vt <hash|ip|domain> — VirusTotal reputation\n"
    "  /shodan <ip> — Shodan host info\n"
    "  /abuseip <ip> — AbuseIPDB reputation\n"
    "  /cve <CVE-ID> — NVD CVE details\n\n"
    "*Breach checks:*\n"
    "  /pwnedpw <password> — is this password breached? (free, k-anonymity)\n"
    "  /pwned <email> — breached accounts (needs HIBP key)\n\n"
    "*Active recon* (requires target in scope.yaml):\n"
    "  /scope — show authorized targets\n"
    "  /portscan <host> \\[ports] — TCP port scan + banners\n\n"
    "*Monitoring* (bot alerts you):\n"
    "  /watch cert <host> — alert on cert expiry\n"
    "  /watch ports <host> — alert on port changes (scope-gated)\n"
    "  /watches — list your watches\n"
    "  /unwatch <id> — remove a watch\n\n"
    "*Utility:*\n"
    "  /myid — show your Telegram user ID\n"
    "  /help — this message"
)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(
        "👋 Security Ops Bot online. Send /help for commands.",
    )


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Global error handler — logs the traceback and keeps the bot alive.

    Without this, an unhandled exception in any command would propagate and
    could stop the bot. Here it's logged and the user gets a clean message.
    """
    log.exception("Unhandled error while processing update", exc_info=context.error)
    if isinstance(update, Update) and update.effective_message:
        try:
            await update.effective_message.reply_text(
                "⚠️ Something went wrong handling that command. It's been logged."
            )
        except Exception:  # noqa: BLE001 — never let the error handler itself raise
            pass


@restricted
async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.effective_message.reply_text(HELP_TEXT, parse_mode="Markdown")


async def myid(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Unrestricted on purpose, so a new user can discover their ID."""
    user = update.effective_user
    await update.effective_message.reply_text(
        f"Your Telegram user ID is: `{user.id if user else 'unknown'}`",
        parse_mode="Markdown",
    )


def main() -> None:
    config.validate()
    app = Application.builder().token(config.TELEGRAM_BOT_TOKEN).build()

    # Utility
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("myid", myid))

    # OSINT
    app.add_handler(CommandHandler("dns", osint.dns_lookup))
    app.add_handler(CommandHandler("whois", osint.whois_lookup))
    app.add_handler(CommandHandler("headers", osint.headers_check))
    app.add_handler(CommandHandler("subs", osint.subdomains))
    app.add_handler(CommandHandler("tls", tls.tls_inspect))
    app.add_handler(CommandHandler("audit", audit.audit))

    # Threat intel
    app.add_handler(CommandHandler("vt", threatintel.virustotal))
    app.add_handler(CommandHandler("shodan", threatintel.shodan))
    app.add_handler(CommandHandler("abuseip", threatintel.abuseip))
    app.add_handler(CommandHandler("cve", threatintel.cve))

    # Breach checks
    app.add_handler(CommandHandler("pwnedpw", breach.pwned_password))
    app.add_handler(CommandHandler("pwned", breach.pwned_email))

    # Active recon (scope-gated)
    app.add_handler(CommandHandler("scope", recon.show_scope))
    app.add_handler(CommandHandler("portscan", recon.portscan))

    # Monitoring
    app.add_handler(CommandHandler("watch", monitor.watch))
    app.add_handler(CommandHandler("watches", monitor.watches))
    app.add_handler(CommandHandler("unwatch", monitor.unwatch))

    # Background monitoring job (requires the job-queue extra).
    if app.job_queue is not None:
        interval = max(1, config.MONITOR_INTERVAL_MIN) * 60
        app.job_queue.run_repeating(monitor.check_watches, interval=interval, first=30)
        log.info("Monitoring job scheduled every %s min.", config.MONITOR_INTERVAL_MIN)
    else:
        log.warning("Job queue unavailable — /watch alerts won't fire. "
                    "Install with: pip install 'python-telegram-bot[job-queue]'")

    # Global error handler — keeps the bot alive through any command error.
    app.add_error_handler(on_error)

    if not config.ALLOWED_USER_IDS:
        log.warning("ALLOWED_USER_IDS is empty — bot runs in discovery mode "
                    "(send /myid to get your ID, then add it to .env).")

    log.info("Bot starting (polling)…")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
