"""Publicly exposed e-mail addresses.

Addresses are also harvested by the crt.sh and WHOIS collectors; this module adds:

* Hunter.io domain search (optional, needs ``HUNTER_API_KEY``)
* The target's own ``/.well-known/security.txt`` (RFC 9116) – disabled by default because it is
  the one request that goes to the target's web server instead of a third-party data source.
"""

from __future__ import annotations

import httpx

from ..config import Settings
from ..db import Finding
from ..validators import Target
from .base import CollectorResult, email_finding, extract_emails, safe_error

HUNTER_URL = "https://api.hunter.io/v2/domain-search"


class HunterCollector:
    name = "hunter"

    def __init__(self, client: httpx.AsyncClient, settings: Settings):
        self.client = client
        self.settings = settings

    async def collect(self, target: Target) -> CollectorResult:
        if target.kind != "domain":
            return CollectorResult(self.name, skipped=True, note="needs a domain target")
        if not self.settings.hunter_api_key:
            return CollectorResult(self.name, skipped=True, note="HUNTER_API_KEY not set")
        try:
            r = await self.client.get(HUNTER_URL, params={
                "domain": target.value, "limit": 100, "api_key": self.settings.hunter_api_key})
            r.raise_for_status()
            emails = r.json().get("data", {}).get("emails", [])
        except Exception as exc:  # noqa: BLE001
            return CollectorResult(self.name, error=safe_error(exc))
        findings: list[Finding] = []
        for e in emails:
            value = (e.get("value") or "").lower()
            if value:
                findings.append(email_finding(
                    value, self.name, target.value, confidence=e.get("confidence"),
                    kind=e.get("type"), position=e.get("position"), via="hunter.io index"))
        return CollectorResult(self.name, findings)


class SecurityTxtCollector:
    name = "securitytxt"

    def __init__(self, client: httpx.AsyncClient, settings: Settings):
        self.client = client
        self.settings = settings

    async def collect(self, target: Target) -> CollectorResult:
        if target.kind != "domain":
            return CollectorResult(self.name, skipped=True, note="needs a domain target")
        if not self.settings.contact_target_directly:
            return CollectorResult(self.name, skipped=True,
                                   note="disabled (OSINT_CONTACT_TARGET_DIRECTLY=false) – no request to target")
        if not target.ips:
            return CollectorResult(self.name, skipped=True, note="target did not resolve to a public IP")
        try:
            r = await self.client.get(f"https://{target.value}/.well-known/security.txt",
                                      follow_redirects=False)  # never follow into internal hosts
            if r.status_code != 200:
                return CollectorResult(self.name, note=f"no security.txt (HTTP {r.status_code})")
            text = r.text[:20000]
        except Exception as exc:  # noqa: BLE001
            return CollectorResult(self.name, error=safe_error(exc))
        contacts = [ln.split(":", 1)[1] for ln in text.splitlines() if ln.lower().startswith("contact:")]
        emails = set().union(*(extract_emails(c) for c in contacts)) if contacts else set()
        return CollectorResult(self.name, [
            email_finding(e, self.name, target.value, via="security.txt") for e in sorted(emails)])
