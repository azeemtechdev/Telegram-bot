"""Scope / rules-of-engagement checking for ACTIVE commands.

Passive OSINT does not use this. Only active modules (scanning, probing)
call `is_in_scope()` before touching a target, so the bot never fires at
anything you haven't recorded as authorized.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SCOPE_FILE = Path(__file__).parent / "scope.yaml"


@dataclass
class Scope:
    """Loaded view of scope.yaml."""

    hostnames: set[str] = field(default_factory=set)        # exact: app.x.com
    wildcards: list[str] = field(default_factory=list)      # "*.x.com" -> ".x.com"
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    loaded: bool = False

    def is_empty(self) -> bool:
        return not (self.hostnames or self.wildcards or self.networks)


def load_scope(path: Path = SCOPE_FILE) -> Scope:
    """Read scope.yaml. Returns an empty (not loaded) Scope if absent."""
    scope = Scope()
    if not path.exists():
        return scope

    data = yaml.safe_load(path.read_text()) or {}
    for engagement in data.get("engagements", []) or []:
        for target in engagement.get("targets", []) or []:
            target = str(target).strip().lower()
            if not target:
                continue
            if target.startswith("*."):
                # "*.client.com" -> suffix ".client.com"
                scope.wildcards.append(target[1:])
            elif "/" in target:
                try:
                    scope.networks.append(ipaddress.ip_network(target, strict=False))
                except ValueError:
                    pass
            else:
                try:
                    # A bare IP still lands here; store as /32 network too.
                    scope.networks.append(ipaddress.ip_network(target, strict=False))
                except ValueError:
                    scope.hostnames.add(target)
    scope.loaded = True
    return scope


def _ip_in_networks(ip_str: str, scope: Scope) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in scope.networks)


def is_in_scope(target: str, scope: Scope) -> tuple[bool, str]:
    """Return (allowed, reason).

    A target is in scope if it matches an exact hostname, a wildcard domain,
    a listed IP/CIDR, OR if its DNS name resolves to an in-scope IP.
    """
    target = target.strip().lower()
    if scope.is_empty():
        return False, "scope.yaml is empty or missing — no targets are authorized yet."

    # Exact hostname match
    if target in scope.hostnames:
        return True, "exact hostname match"

    # Wildcard domain match (".client.com" matches "a.client.com" and "client.com")
    for suffix in scope.wildcards:
        if target == suffix.lstrip(".") or target.endswith(suffix):
            return True, f"matches wildcard *{suffix}"

    # Direct IP / CIDR match
    if _ip_in_networks(target, scope):
        return True, "IP within an authorized range"

    # Hostname that resolves to an authorized IP
    try:
        resolved = socket.gethostbyname(target)
        if _ip_in_networks(resolved, scope):
            return True, f"resolves to authorized IP {resolved}"
    except (socket.gaierror, UnicodeError):
        pass

    return False, "not in any authorized engagement — add it to scope.yaml first."
