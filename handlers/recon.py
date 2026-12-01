"""ACTIVE recon — touches the target directly, so every command here checks
scope.yaml first via `is_in_scope()`.

  /scope             Show currently authorized targets
  /portscan <host> [ports]   TCP connect scan (default: common ports)

The port scan uses plain asyncio TCP connects (no external scanner needed),
so it is portable but intentionally modest. Swap in nmap later if you want
deeper service/version detection.
"""
from __future__ import annotations

import asyncio

from telegram import Update
from telegram.ext import ContextTypes

from scope import load_scope, is_in_scope
from .common import code_block, require_args, restricted

# A small set of common ports for the default scan.
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]

MAX_PORTS = 1024          # cap per invocation to keep scans quick/safe
CONNECT_TIMEOUT = 1.5     # seconds per port
CONCURRENCY = 200         # simultaneous connection attempts


def _parse_ports(arg: str | None) -> list[int]:
    """Parse '22,80,443' or '1-1000' or default to COMMON_PORTS."""
    if not arg:
        return COMMON_PORTS
    ports: set[int] = set()
    for part in arg.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            if lo.isdigit() and hi.isdigit():
                ports.update(range(int(lo), int(hi) + 1))
        elif part.isdigit():
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


# Common port -> likely service, used as a hint when no banner is returned.
PORT_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}
BANNER_READ = 160  # bytes


def _clean_banner(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace").strip()
    text = "".join(c if 32 <= ord(c) < 127 else "." for c in text)
    return text[:80]


async def _check_port(host: str, port: int, sem: asyncio.Semaphore) -> tuple[int, str] | None:
    """Return (port, service/banner) if open, else None."""
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None

        banner = ""
        try:
            # HTTP(S) ports won't talk first — nudge them with a request.
            if port in (80, 8080, 443, 8443):
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                await writer.drain()
            raw = await asyncio.wait_for(reader.read(BANNER_READ), timeout=1.5)
            if raw:
                first_line = _clean_banner(raw.split(b"\n", 1)[0])
                banner = first_line
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass

        service = banner or PORT_HINTS.get(port, "")
        return port, service


async def scan_open_ports(host: str, ports: list[int] | None = None) -> list[int]:
    """Reusable scan: return the sorted list of open ports (numbers only).

    Used by both /portscan and the background monitor. Does NOT check scope —
    callers are responsible for the scope gate.
    """
    ports = ports or COMMON_PORTS
    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*[_check_port(host, p, sem) for p in ports])
    return sorted(r[0] for r in results if r is not None)


@restricted
async def show_scope(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    scope = load_scope()
    if scope.is_empty():
        await update.effective_message.reply_text(
            "No authorized targets. Copy scope.yaml.example to scope.yaml and "
            "add the engagements you're authorized to test."
        )
        return
    lines = ["Authorized targets (scope.yaml):", "=" * 40]
    lines += [f"  host     {h}" for h in sorted(scope.hostnames)]
    lines += [f"  wildcard *{w}" for w in scope.wildcards]
    lines += [f"  net      {n}" for n in scope.networks]
    await update.effective_message.reply_text(code_block("\n".join(lines)), parse_mode="Markdown")


@restricted
@require_args(1, "Usage: /portscan <host> [ports]\n"
                 "Examples:\n  /portscan 10.0.0.5\n  /portscan host 22,80,443\n"
                 "  /portscan host 1-1000\n\n"
                 "Target must be listed in scope.yaml.")
async def portscan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    host = context.args[0].strip()
    ports = _parse_ports(context.args[1] if len(context.args) > 1 else None)

    if len(ports) > MAX_PORTS:
        await update.effective_message.reply_text(
            f"Refusing: {len(ports)} ports requested (max {MAX_PORTS} per scan)."
        )
        return

    # --- SCOPE GATE: the one check that enforces authorization ---
    scope = load_scope()
    allowed, reason = is_in_scope(host, scope)
    if not allowed:
        await update.effective_message.reply_text(
            f"⛔ Target '{host}' is NOT in scope.\nReason: {reason}\n\n"
            "Add it to scope.yaml (your rules-of-engagement record) first."
        )
        return

    msg = await update.effective_message.reply_text(
        f"🎯 Scanning {host} ({len(ports)} ports) — authorized: {reason} …"
    )

    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*[_check_port(host, p, sem) for p in ports])
    open_ports = sorted((r for r in results if r is not None), key=lambda x: x[0])

    if open_ports:
        body = "\n".join(
            f"  {p:>5}/tcp  open   {svc}".rstrip() for p, svc in open_ports
        )
        out = f"Open ports on {host}:\n{'=' * 40}\n{body}\n\n({len(open_ports)} open / {len(ports)} scanned)"
    else:
        out = f"No open ports found on {host} ({len(ports)} scanned)."
    await msg.edit_text(code_block(out), parse_mode="Markdown")
