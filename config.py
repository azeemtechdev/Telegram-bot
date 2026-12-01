"""Central configuration — loads secrets from the environment (.env file)."""
from __future__ import annotations

import os
from dotenv import load_dotenv

# Load variables from a local .env file into the environment, if present.
load_dotenv()


def _parse_ids(raw: str | None) -> set[int]:
    """Turn '123,456' into {123, 456}; ignore blanks and junk."""
    if not raw:
        return set()
    ids: set[int] = set()
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if chunk.isdigit():
            ids.add(int(chunk))
    return ids


# --- Core ---
TELEGRAM_BOT_TOKEN: str | None = os.getenv("TELEGRAM_BOT_TOKEN")

# Set of Telegram user IDs allowed to talk to the bot. Empty = nobody is
# gated yet (the bot will tell any user their ID so you can add it).
ALLOWED_USER_IDS: set[int] = _parse_ids(os.getenv("ALLOWED_USER_IDS"))

# --- Optional threat-intel API keys ---
VIRUSTOTAL_API_KEY: str | None = os.getenv("VIRUSTOTAL_API_KEY")
SHODAN_API_KEY: str | None = os.getenv("SHODAN_API_KEY")
ABUSEIPDB_API_KEY: str | None = os.getenv("ABUSEIPDB_API_KEY")
HIBP_API_KEY: str | None = os.getenv("HIBP_API_KEY")

# --- Monitoring: how often (minutes) background watches run ---
MONITOR_INTERVAL_MIN: int = int(os.getenv("MONITOR_INTERVAL_MIN", "60"))


def validate() -> None:
    """Fail fast with a clear message if the bot can't possibly run."""
    if not TELEGRAM_BOT_TOKEN:
        raise SystemExit(
            "TELEGRAM_BOT_TOKEN is not set. Copy .env.example to .env and "
            "paste the token you got from @BotFather."
        )
