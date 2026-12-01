"""Tiny JSON-backed store for background 'watches'.

Persisted to watches.json (gitignored) so watches survive restarts. This is a
single-process asyncio bot, so plain file read/write is fine — no locking.

A watch record:
    {
      "id": "w3",
      "chat_id": 123456,        # where to send alerts
      "kind": "cert" | "ports", # what to monitor
      "target": "example.com",
      "state": {...},           # last-known snapshot (days left / open ports)
      "created": "2026-12-01T..."
    }
"""
from __future__ import annotations

import json
from pathlib import Path

WATCHES_FILE = Path(__file__).parent / "watches.json"


def _load() -> dict:
    if not WATCHES_FILE.exists():
        return {"seq": 0, "watches": []}
    try:
        return json.loads(WATCHES_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return {"seq": 0, "watches": []}


def _save(data: dict) -> None:
    WATCHES_FILE.write_text(json.dumps(data, indent=2))


def list_watches(chat_id: int | None = None) -> list[dict]:
    data = _load()
    watches = data["watches"]
    if chat_id is not None:
        watches = [w for w in watches if w["chat_id"] == chat_id]
    return watches


def add_watch(chat_id: int, kind: str, target: str, state: dict) -> str:
    from datetime import datetime, timezone

    data = _load()
    data["seq"] += 1
    wid = f"w{data['seq']}"
    data["watches"].append({
        "id": wid,
        "chat_id": chat_id,
        "kind": kind,
        "target": target,
        "state": state,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    _save(data)
    return wid


def remove_watch(wid: str, chat_id: int) -> bool:
    data = _load()
    before = len(data["watches"])
    data["watches"] = [
        w for w in data["watches"] if not (w["id"] == wid and w["chat_id"] == chat_id)
    ]
    changed = len(data["watches"]) != before
    if changed:
        _save(data)
    return changed


def update_state(wid: str, state: dict) -> None:
    data = _load()
    for w in data["watches"]:
        if w["id"] == wid:
            w["state"] = state
            break
    _save(data)
