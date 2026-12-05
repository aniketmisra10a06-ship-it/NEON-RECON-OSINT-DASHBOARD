"""Turn a scan's findings into ready-to-plot series for Chart.js."""

from __future__ import annotations

from collections import Counter
from typing import Any

TREND_METRICS = ("subdomains", "certificates", "ports", "vulns", "emails", "hosts")


def _top(counter: Counter, n: int) -> dict[str, list]:
    items = counter.most_common(n)
    return {"labels": [str(k) for k, _ in items], "values": [v for _, v in items]}


def scan_charts(findings: list[dict[str, Any]]) -> dict[str, Any]:
    ports: Counter = Counter()
    services: Counter = Counter()
    issuers: Counter = Counter()
    cert_months: Counter = Counter()
    email_kinds: Counter = Counter()
    sub_first_seen: Counter = Counter()

    for f in findings:
        d = f["data"]
        if f["type"] == "port":
            ports[d.get("port")] += 1
            services[d.get("product") or "unidentified"] += 1
        elif f["type"] == "certificate":
            issuers[d.get("issuer") or "unknown"] += 1
            if d.get("not_before"):
                cert_months[d["not_before"][:7]] += 1
        elif f["type"] == "email":
            email_kinds["role-based" if d.get("role_based") else "personal"] += 1
        elif f["type"] == "subdomain" and d.get("first_seen"):
            sub_first_seen[d["first_seen"][:4]] += 1

    months = sorted(cert_months)[-24:]
    years = sorted(sub_first_seen)
    return {
        "ports": _top(Counter({str(k): v for k, v in ports.items()}), 12),
        "services": _top(services, 8),
        "issuers": _top(issuers, 6),
        "cert_timeline": {"labels": months, "values": [cert_months[m] for m in months]},
        "email_kinds": _top(email_kinds, 2),
        "subdomain_first_seen": {"labels": years, "values": [sub_first_seen[y] for y in years]},
    }


def trend_series(scans: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "labels": [s["started_at"] for s in scans],
        "scan_ids": [s["id"] for s in scans],
        "series": {m: [s["summary"].get(m, 0) for s in scans] for m in TREND_METRICS},
        "new_subdomains": [s["summary"].get("new_subdomain_count", 0) for s in scans],
    }
