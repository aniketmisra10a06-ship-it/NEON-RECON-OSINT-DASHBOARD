"""Target validation and DNS helpers.

Only *public* targets are accepted: private, loopback, link-local and other
non-global addresses are rejected so the tool can't be pointed at an internal network.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example")


class InvalidTarget(ValueError):
    """Raised when a user-supplied target is not an acceptable public domain / IP."""


@dataclass
class Target:
    value: str
    kind: str  # "domain" | "ip"
    ips: list[str] = field(default_factory=list)  # filled in by the scan service


def _strip(raw: str) -> str:
    t = raw.strip().lower()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t)  # drop scheme
    t = t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]  # drop path/query
    if "@" in t:
        t = t.rsplit("@", 1)[1]  # drop userinfo
    if t.startswith("*."):
        t = t[2:]
    if t.startswith("[") and "]" in t:  # [v6]:port
        return t[1 : t.index("]")]
    if t.count(":") == 1:  # host:port
        t = t.split(":", 1)[0]
    return t.rstrip(".")


def parse_target(raw: str, *, allow_reserved_suffixes: bool = False) -> Target:
    """Normalise ``raw`` into a :class:`Target` or raise :class:`InvalidTarget`."""
    if not raw or len(raw) > 300:
        raise InvalidTarget("Target must be a domain name or IP address.")
    t = _strip(raw)
    if not t:
        raise InvalidTarget("Target must be a domain name or IP address.")

    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise InvalidTarget("Only public IP addresses can be scanned (private/reserved range rejected).")
        return Target(value=str(ip), kind="ip", ips=[str(ip)])

    if len(t) > 253 or "." not in t:
        raise InvalidTarget("Enter a fully-qualified domain such as example.com.")
    labels = t.split(".")
    if not all(_LABEL.match(label) for label in labels) or not _TLD.match(labels[-1]):
        raise InvalidTarget("That does not look like a valid domain name.")
    if not allow_reserved_suffixes and ("." + t).endswith(_BLOCKED_SUFFIXES):
        raise InvalidTarget("Reserved / internal domain suffixes are not allowed.")
    return Target(value=t, kind="domain")


async def resolve_public_ips(host: str) -> list[str]:
    """Resolve ``host`` and keep only globally-routable addresses."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    found: set[str] = set()
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        try:
            if ipaddress.ip_address(addr).is_global:
                found.add(addr)
        except ValueError:
            continue
    return sorted(found, key=lambda a: (":" in a, a))  # IPv4 first
