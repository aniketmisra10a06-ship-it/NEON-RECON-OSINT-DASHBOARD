"""Registration data: RDAP (the structured successor of WHOIS) with a raw WHOIS fallback."""

from __future__ import annotations

import asyncio
import re
import socket
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any

import httpx

from ..config import Settings
from ..db import Finding
from ..validators import Target
from .base import CollectorResult, email_finding, extract_emails, safe_error

RDAP_DOMAIN = "https://rdap.org/domain/{d}"
RDAP_IP = "https://rdap.org/ip/{ip}"


# --------------------------------------------------------------------------- parsing
def _entities(doc: dict) -> Iterator[dict]:
    for ent in doc.get("entities", []) or []:
        yield ent
        yield from _entities(ent)


def _vcard(ent: dict) -> dict[str, Any]:
    out: dict[str, Any] = {"emails": []}
    arr = ent.get("vcardArray") or []
    for prop in arr[1] if len(arr) > 1 else []:
        if len(prop) < 4:
            continue
        key, value = prop[0], prop[3]
        if key == "fn" and isinstance(value, str):
            out["fn"] = value
        elif key == "org":
            out["org"] = value if isinstance(value, str) else ", ".join(map(str, value))
        elif key == "email" and isinstance(value, str):
            out["emails"].append(value.lower())
    return out


def _days_until(date_iso: str | None) -> int | None:
    if not date_iso:
        return None
    try:
        dt = datetime.fromisoformat(date_iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (dt - datetime.now(timezone.utc)).days
    except ValueError:
        return None


def parse_rdap_domain(doc: dict) -> tuple[dict[str, Any], set[str]]:
    events = {e.get("eventAction"): e.get("eventDate") for e in doc.get("events", []) or []}
    registrar, emails = None, set()
    for ent in _entities(doc):
        vc = _vcard(ent)
        emails.update(vc["emails"])
        if "registrar" in (ent.get("roles") or []) and not registrar:
            registrar = vc.get("fn") or vc.get("org")
    expires = events.get("expiration")
    data = {
        "kind": "domain",
        "registrar": registrar,
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": expires,
        "days_to_expiry": _days_until(expires),
        "status": doc.get("status", []),
        "nameservers": sorted({n["ldhName"].lower() for n in doc.get("nameservers") or [] if n.get("ldhName")}),
        "dnssec": bool((doc.get("secureDNS") or {}).get("delegationSigned")),
        "source_protocol": "rdap",
    }
    return data, emails


def parse_rdap_ip(doc: dict) -> tuple[dict[str, Any], set[str]]:
    emails = set()
    for ent in _entities(doc):
        emails.update(_vcard(ent)["emails"])
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in doc.get("cidr0_cidrs", []) or []]
    return {
        "kind": "ip", "network_name": doc.get("name"), "handle": doc.get("handle"), "country": doc.get("country"),
        "range": f"{doc.get('startAddress')} – {doc.get('endAddress')}", "cidr": cidrs, "type": doc.get("type"),
        "source_protocol": "rdap",
    }, emails


_WHOIS_KEYS = {
    "registrar": "registrar", "creation date": "created", "created": "created",
    "registry expiry date": "expires", "registrar registration expiration date": "expires", "expires": "expires",
    "updated date": "updated", "last updated": "updated",
}


def parse_raw_whois(text: str) -> tuple[dict[str, Any], set[str]]:
    data: dict[str, Any] = {"kind": "domain", "nameservers": [], "status": [], "source_protocol": "whois"}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if not v:
            continue
        if k in _WHOIS_KEYS and not data.get(_WHOIS_KEYS[k]):
            data[_WHOIS_KEYS[k]] = v
        elif k in ("name server", "nserver"):
            data["nameservers"].append(v.split()[0].lower())
        elif k in ("domain status", "status"):
            data["status"].append(v.split()[0])
    data["nameservers"] = sorted(set(data["nameservers"]))
    data["days_to_expiry"] = _days_until(data.get("expires"))
    return data, extract_emails(text)


def _whois_query(server: str, query: str, timeout: float = 10.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode())
        chunks = []
        while len(chunks) < 200:
            buf = s.recv(4096)
            if not buf:
                break
            chunks.append(buf)
    return b"".join(chunks).decode("utf-8", "replace")


def raw_whois(domain: str) -> str:
    """IANA → registry referral chain (blocking; run in a thread)."""
    first = _whois_query("whois.iana.org", domain)
    m = re.search(r"^whois:\s*(\S+)", first, re.I | re.M)
    if not m:
        return first
    return _whois_query(m.group(1), domain)


class WhoisCollector:
    name = "whois"

    def __init__(self, client: httpx.AsyncClient, settings: Settings):
        self.client = client
        self.settings = settings

    async def collect(self, target: Target) -> CollectorResult:
        is_domain = target.kind == "domain"
        url = RDAP_DOMAIN.format(d=target.value) if is_domain else RDAP_IP.format(ip=target.value)
        data: dict[str, Any] | None = None
        emails: set[str] = set()
        rdap_error: str | None = None
        try:
            r = await self.client.get(url, headers={"Accept": "application/rdap+json"})
            if r.status_code == 404:
                rdap_error = "no RDAP record"
            else:
                r.raise_for_status()
                data, emails = (parse_rdap_domain if is_domain else parse_rdap_ip)(r.json())
        except Exception as exc:  # noqa: BLE001
            rdap_error = safe_error(exc)

        if data is None and is_domain:  # fall back to classic WHOIS on port 43
            try:
                text = await asyncio.wait_for(asyncio.to_thread(raw_whois, target.value), timeout=25)
                data, emails = parse_raw_whois(text)
            except Exception as exc:  # noqa: BLE001
                return CollectorResult(self.name, error=f"RDAP: {rdap_error}; WHOIS: {safe_error(exc)}")
        if data is None:
            return CollectorResult(self.name, error=f"RDAP: {rdap_error}")

        findings = [Finding(self.name, "whois", target.value, data)]
        domain = target.value if is_domain else None
        findings += [email_finding(e, self.name, domain, via="registration contact") for e in sorted(emails)]
        return CollectorResult(self.name, findings)
