"""Certificate Transparency via crt.sh: certificates, subdomains and e-mail identities."""

from __future__ import annotations

import asyncio
import re
from collections import defaultdict

import httpx

from ..config import Settings
from ..db import Finding
from ..validators import Target
from .base import CollectorResult, email_finding, extract_emails, safe_error

CRTSH_URL = "https://crt.sh/"


def short_issuer(issuer_name: str) -> str:
    """'C=US, O=Let's Encrypt, CN=R3' -> "Let's Encrypt" (falls back to CN, then the raw string)."""
    for key in ("O", "CN"):
        m = re.search(rf"(?:^|,\s*){key}=([^,]+)", issuer_name or "")
        if m:
            return m.group(1).strip().strip('"')
    return (issuer_name or "unknown").strip()[:60]


class CrtShCollector:
    name = "crtsh"

    def __init__(self, client: httpx.AsyncClient, settings: Settings):
        self.client = client
        self.settings = settings

    async def _fetch(self, domain: str) -> list[dict]:
        last: Exception | None = None
        for attempt in range(3):  # crt.sh is often overloaded; retry transient failures
            try:
                r = await self.client.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"})
                if r.status_code >= 500:
                    raise httpx.HTTPStatusError("server error", request=r.request, response=r)
                r.raise_for_status()
                data = r.json()
                if not isinstance(data, list):
                    raise ValueError("unexpected response shape")
                return data
            except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError, ValueError) as exc:
                last = exc
                if attempt < 2:
                    await asyncio.sleep(self.settings.retry_delay)
        assert last is not None
        raise last

    async def collect(self, target: Target) -> CollectorResult:
        if target.kind != "domain":
            return CollectorResult(self.name, skipped=True, note="certificate search needs a domain target")
        domain = target.value
        try:
            rows = await self._fetch(domain)
        except Exception as exc:  # noqa: BLE001 - reported to the user, never raised
            return CollectorResult(self.name, error=safe_error(exc))

        names: dict[str, dict] = defaultdict(lambda: {"certs": 0, "first": None, "last": None, "wildcard": False})
        emails: set[str] = set()
        certs: list[Finding] = []
        seen_ids: set[str] = set()

        for row in rows:
            cert_id = str(row.get("id", ""))
            if cert_id in seen_ids:
                continue
            seen_ids.add(cert_id)
            raw_names = [n.strip().lower() for n in (row.get("name_value") or "").split("\n") if n.strip()]
            cert_names: list[str] = []
            for n in raw_names:
                if "@" in n:
                    emails |= extract_emails(n)
                    continue
                wildcard = n.startswith("*.")
                n = n[2:] if wildcard else n
                if n == domain or n.endswith("." + domain):
                    cert_names.append(n)
                    info = names[n]
                    info["certs"] += 1
                    info["wildcard"] |= wildcard
                    nb = (row.get("not_before") or "")[:10] or None
                    if nb and (info["first"] is None or nb < info["first"]):
                        info["first"] = nb
                    if nb and (info["last"] is None or nb > info["last"]):
                        info["last"] = nb
            certs.append(Finding(self.name, "certificate", cert_id, {
                "common_name": (row.get("common_name") or "").lower(),
                "issuer": short_issuer(row.get("issuer_name", "")),
                "issuer_full": row.get("issuer_name", ""),
                "not_before": (row.get("not_before") or "")[:10],
                "not_after": (row.get("not_after") or "")[:10],
                "logged_at": (row.get("entry_timestamp") or "")[:10],
                "names": sorted(set(cert_names))[:25],
            }))

        total_certs = len(certs)
        certs.sort(key=lambda f: f.data["not_before"], reverse=True)
        certs = certs[: self.settings.max_certificates_stored]

        findings: list[Finding] = list(certs)
        for name, info in sorted(names.items()):
            findings.append(Finding(self.name, "subdomain", name, {
                "first_seen": info["first"], "last_seen": info["last"],
                "cert_count": info["certs"], "wildcard": info["wildcard"],
            }))
        for email in sorted(emails):
            findings.append(email_finding(email, self.name, domain, via="certificate identity"))
        return CollectorResult(self.name, findings, meta={"certificates_total": total_certs})
