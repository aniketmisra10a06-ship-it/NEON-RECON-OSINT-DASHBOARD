"""Exposed services via Shodan.

* With ``SHODAN_API_KEY`` → full ``/shodan/host/{ip}`` data (banners, products, versions, vulns).
* Without a key → the free, keyless Shodan InternetDB (ports, CPEs, hostnames, tags, CVEs).

Only IP addresses that the target resolves to (and that are globally routable) are looked up –
nothing is ever scanned; Shodan returns what it has *already* indexed.
"""

from __future__ import annotations

import re

import httpx

from ..config import Settings
from ..db import Finding
from ..validators import Target
from .base import CollectorResult, safe_error

SHODAN_HOST = "https://api.shodan.io/shodan/host/{ip}"
INTERNETDB = "https://internetdb.shodan.io/{ip}"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


class ShodanCollector:
    name = "shodan"

    def __init__(self, client: httpx.AsyncClient, settings: Settings):
        self.client = client
        self.settings = settings

    async def collect(self, target: Target) -> CollectorResult:
        if not target.ips:
            return CollectorResult(self.name, skipped=True, note="target did not resolve to a public IP")

        findings: list[Finding] = []
        errors: list[str] = []
        mode = "api" if self.settings.shodan_api_key else "internetdb"
        for ip in target.ips[:5]:  # cap fan-out for round-robin DNS
            try:
                got = await (self._host_api(ip) if mode == "api" else self._internetdb(ip))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{ip}: {safe_error(exc)}")
                continue
            findings.extend(got)

        if errors and not findings:
            return CollectorResult(self.name, error="; ".join(errors), meta={"mode": mode})
        note = None if not errors else "partial: " + "; ".join(errors)
        return CollectorResult(self.name, findings, note=note, meta={"mode": mode})

    # ------------------------------------------------------------------ full API
    async def _host_api(self, ip: str) -> list[Finding]:
        r = await self.client.get(SHODAN_HOST.format(ip=ip), params={"key": self.settings.shodan_api_key})
        if r.status_code == 404:  # nothing indexed for this IP
            return []
        r.raise_for_status()
        d = r.json()
        out = [Finding(self.name, "host", ip, {
            "org": d.get("org"), "isp": d.get("isp"), "os": d.get("os"),
            "country": d.get("country_name"), "city": d.get("city"),
            "hostnames": d.get("hostnames", []), "tags": d.get("tags", []),
            "last_update": (d.get("last_update") or "")[:10], "mode": "api",
        })]
        vulns: set[str] = {v.lstrip("!") for v in (d.get("vulns") or [])}
        for svc in d.get("data", []):
            port, transport = svc.get("port"), svc.get("transport", "tcp")
            if port is None:
                continue
            banner = (svc.get("data") or "").strip().replace("\r", "")
            out.append(Finding(self.name, "port", f"{ip}:{port}/{transport}", {
                "ip": ip, "port": int(port), "transport": transport,
                "product": svc.get("product"), "version": svc.get("version"),
                "banner": banner[:240], "timestamp": (svc.get("timestamp") or "")[:10],
            }))
            vulns |= {v.lstrip("!") for v in (svc.get("vulns") or {})}
        out += [Finding(self.name, "vuln", v.upper(), {"ip": ip, "unverified": True})
                for v in sorted(vulns) if CVE_RE.match(v)]
        return out

    # ------------------------------------------------------------- keyless path
    async def _internetdb(self, ip: str) -> list[Finding]:
        r = await self.client.get(INTERNETDB.format(ip=ip))
        if r.status_code == 404:
            return []
        r.raise_for_status()
        d = r.json()
        out = [Finding(self.name, "host", ip, {
            "hostnames": d.get("hostnames", []), "tags": d.get("tags", []),
            "cpes": d.get("cpes", []), "mode": "internetdb",
        })]
        for port in d.get("ports", []):
            out.append(Finding(self.name, "port", f"{ip}:{port}/tcp", {
                "ip": ip, "port": int(port), "transport": "tcp", "product": None, "version": None, "banner": "",
            }))
        out += [Finding(self.name, "vuln", v.upper(), {"ip": ip, "unverified": True})
                for v in d.get("vulns", []) if CVE_RE.match(v)]
        return out
