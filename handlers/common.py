"""Shared helpers: access control, logging, small formatting utilities."""
from __future__ import annotations

import functools
import logging
from collections.abc import Awaitable, Callable

from telegram import Update
from telegram.ext import ContextTypes

import config

log = logging.getLogger("secbot")

Handler = Callable[[Update, ContextTypes.DEFAULT_TYPE], Awaitable[None]]


def restricted(func: Handler) -> Handler:
    """Decorator: only allow users whose ID is in ALLOWED_USER_IDS.

    If the allowlist is empty, the bot runs in 'discovery' mode: it refuses
    to do work but tells the user their ID so they can add it to .env.
    """

    @functools.wraps(func)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        user = update.effective_user
        uid = user.id if user else None

        if not config.ALLOWED_USER_IDS:
            await update.effective_message.reply_text(
                "⚠️ No users are authorized yet.\n"
                f"Your Telegram ID is: `{uid}`\n"
                "Add it to ALLOWED_USER_IDS in your .env and restart the bot.",
                parse_mode="Markdown",
            )
            log.warning("Blocked (empty allowlist) user_id=%s", uid)
            return

        if uid not in config.ALLOWED_USER_IDS:
            await update.effective_message.reply_text("⛔ You are not authorized to use this bot.")
            log.warning("Blocked unauthorized user_id=%s", uid)
            return

        log.info("cmd=%s user_id=%s args=%s", func.__name__, uid, context.args)
        await func(update, context)

    return wrapper


def require_args(count: int, usage: str) -> Callable[[Handler], Handler]:
    """Decorator: ensure at least `count` args, else show usage."""

    def deco(func: Handler) -> Handler:
        @functools.wraps(func)
        async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
            if len(context.args) < count:
                await update.effective_message.reply_text(usage)
                return
            await func(update, context)

        return wrapper

    return deco


def code_block(text: str, limit: int = 3900) -> str:
    """Wrap text in a Telegram-safe fenced code block (truncate if huge)."""
    if len(text) > limit:
        text = text[:limit] + "\n… (truncated)"
    return f"```\n{text}\n```"
