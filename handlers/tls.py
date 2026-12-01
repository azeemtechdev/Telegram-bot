"""TLS / certificate inspection — a standard handshake with a public service,
treated as passive (like /headers), so no scope gate.

  /tls <host[:port]>   Inspect the TLS cert: issuer, subject, SANs, validity,
                       expiry, signature algorithm, negotiated protocol.
                       Works even on expired / self-signed certs.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID
from telegram import Update
from telegram.ext import ContextTypes

from .common import code_block, require_args, restricted

HANDSHAKE_TIMEOUT = 10


def _subject_name(name: x509.Name) -> str:
    def first(oid):
        vals = name.get_attributes_for_oid(oid)
        return vals[0].value if vals else None

    parts = []
    if (cn := first(NameOID.COMMON_NAME)):
        parts.append(f"CN={cn}")
    if (o := first(NameOID.ORGANIZATION_NAME)):
        parts.append(f"O={o}")
    if (c := first(NameOID.COUNTRY_NAME)):
        parts.append(f"C={c}")
    return ", ".join(parts) or name.rfc4514_string()


def _fetch_cert(host: str, port: int) -> tuple[x509.Certificate, str | None, tuple | None]:
    """Handshake WITHOUT verification so we can read broken/expired/self-signed
    certs — the whole point of an inspector. Returns (cert, protocol, cipher)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=HANDSHAKE_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            proto = ssock.version()
            cipher = ssock.cipher()
    return x509.load_der_x509_certificate(der), proto, cipher


def get_cert_expiry(host: str, port: int = 443) -> tuple[int, str]:
    """Lightweight helper for the monitor: (days_left, 'YYYY-MM-DD')."""
    cert, _, _ = _fetch_cert(host, port)
    not_after = cert.not_valid_after_utc
    days = (not_after - dt.datetime.now(dt.timezone.utc)).days
    return days, f"{not_after:%Y-%m-%d}"


def _inspect(host: str, port: int) -> str:
    cert, proto, cipher = _fetch_cert(host, port)
    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc
    days = (not_after - now).days

    lines = [f"TLS certificate — {host}:{port}", "=" * 40]
    lines.append(f"Protocol  : {proto}")
    if cipher:
        lines.append(f"Cipher    : {cipher[0]}")
    lines.append("")
    lines.append(f"Subject   : {_subject_name(cert.subject)}")
    lines.append(f"Issuer    : {_subject_name(cert.issuer)}")
    lines.append(f"Serial    : {cert.serial_number:x}")
    lines.append(f"Sig algo  : {cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else '?'}")
    lines.append(f"SHA-256   : {cert.fingerprint(hashes.SHA256()).hex()}")
    lines.append("")
    lines.append(f"Valid from : {not_before:%Y-%m-%d %H:%M UTC}")
    lines.append(f"Valid until: {not_after:%Y-%m-%d %H:%M UTC}")
    if days < 0:
        lines.append(f"Status     : 🔴 EXPIRED {abs(days)} days ago")
    elif days <= 30:
        lines.append(f"Status     : 🟠 expires in {days} days")
    else:
        lines.append(f"Status     : 🟢 valid ({days} days left)")

    # Self-signed check
    if cert.issuer == cert.subject:
        lines.append("Note       : ⚠️ self-signed (issuer == subject)")

    # SANs
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = ext.value.get_values_for_type(x509.DNSName)
        if sans:
            lines.append("")
            lines.append(f"SANs ({len(sans)}):")
            for s in sans[:25]:
                lines.append(f"  {s}")
            if len(sans) > 25:
                lines.append(f"  … +{len(sans) - 25} more")
    except x509.ExtensionNotFound:
        pass

    return "\n".join(lines)


@restricted
@require_args(1, "Usage: /tls <host[:port]>\nExample: /tls example.com  or  /tls example.com:8443")
async def tls_inspect(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    arg = context.args[0].strip().replace("https://", "").replace("http://", "").rstrip("/")
    if ":" in arg:
        host, _, port_s = arg.partition(":")
        port = int(port_s) if port_s.isdigit() else 443
    else:
        host, port = arg, 443

    msg = await update.effective_message.reply_text(f"🔐 TLS handshake with {host}:{port} …")
    try:
        result = await asyncio.to_thread(_inspect, host, port)
    except (socket.gaierror, socket.timeout, ConnectionError, ssl.SSLError, OSError, ValueError) as exc:
        await msg.edit_text(code_block(f"TLS inspection failed: {exc}"), parse_mode="Markdown")
        return
    await msg.edit_text(code_block(result), parse_mode="Markdown")
