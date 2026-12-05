"""Seed the database with *fictional* demo data so the dashboard can be explored without API keys.

    python -m app.demo            # writes to OSINT_DB_PATH (default data/osint.db)

All hostnames, e-mail addresses and IPs below are made up (RFC 5737 documentation IPs, reserved
``.example`` TLD). Nothing here is real reconnaissance data.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from .config import load_settings
from .db import Database, Finding

DEMO_TARGET = "acme-corp.example"
PREFIXES = ["www", "api", "mail", "vpn", "dev", "staging", "portal", "cdn", "git", "jenkins", "grafana", "sso",
            "docs", "shop", "blog", "status", "intranet", "files", "crm", "jira", "wiki", "auth", "db-admin",
            "legacy", "test", "mx1", "mx2", "ns1", "ns2", "assets"]
ISSUERS = [("Let's Encrypt", 0.62), ("Sectigo Limited", 0.14), ("DigiCert Inc", 0.12), ("Google Trust Services", 0.08),
           ("Amazon", 0.04)]
SERVICES = [(22, "OpenSSH", "8.9p1"), (80, "nginx", "1.22.1"), (443, "nginx", "1.22.1"), (8080, "Jetty", "9.4.43"),
            (3306, "MySQL", "5.7.38"), (8443, "Apache Tomcat", "9.0.54"), (21, "vsftpd", "3.0.3"),
            (25, "Postfix smtpd", None), (5432, "PostgreSQL", "13.4"), (9200, "Elasticsearch", "7.10.2"),
            (6379, "Redis", "6.0.16"), (3389, "Microsoft RDP", None)]
VULNS = ["CVE-2021-41773", "CVE-2022-22965", "CVE-2019-11043", "CVE-2020-1938", "CVE-2021-44228", "CVE-2023-44487"]
IPS = ["203.0.113.10", "203.0.113.24", "198.51.100.7"]


def seed_demo(db: Database, *, scans: int = 8, seed: int = 7) -> int:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    names = [f"{p}.{DEMO_TARGET}" for p in PREFIXES]
    first_scan_id = 0
    for i in range(scans):
        started = now - timedelta(days=(scans - 1 - i) * 6, hours=rng.randint(0, 5))
        scan_id = db.create_scan(DEMO_TARGET, "domain", started_at=started.isoformat(timespec="seconds"),
                                 status="running")
        first_scan_id = first_scan_id or scan_id
        n_subs = 12 + int(i * (len(names) - 12) / max(1, scans - 1))
        subs = names[:n_subs]
        findings: list[Finding] = []

        # certificates (spread over 3 years, more recent = more frequent: LE 90-day rotation)
        n_certs = 40 + i * 9
        for c in range(n_certs):
            issued = started - timedelta(days=int(rng.expovariate(1 / 240)))
            issuer = rng.choices([x for x, _ in ISSUERS], [w for _, w in ISSUERS])[0]
            cn = rng.choice(subs)
            findings.append(Finding("crtsh", "certificate", str(7_000_000_000 + i * 1000 + c), {
                "common_name": cn, "issuer": issuer, "issuer_full": f"C=US, O={issuer}",
                "not_before": issued.date().isoformat(),
                "not_after": (issued + timedelta(days=90 if "Encrypt" in issuer else 365)).date().isoformat(),
                "logged_at": issued.date().isoformat(), "names": [cn], "sources": ["crtsh"]}))
        for s in subs:
            findings.append(Finding("crtsh", "subdomain", s, {
                "first_seen": (now - timedelta(days=rng.randint(30, 1000))).date().isoformat(),
                "cert_count": rng.randint(1, 14), "wildcard": rng.random() < 0.1, "sources": ["crtsh"]}))

        # exposed services
        n_hosts = 2 if i < scans // 2 else 3
        for ip in IPS[:n_hosts]:
            findings.append(Finding("shodan", "host", ip, {
                "org": "Example Cloud Hosting", "country": "Netherlands", "os": "Linux",
                "hostnames": [rng.choice(subs)], "tags": ["cloud"], "mode": "api", "sources": ["shodan"]}))
            for port, product, version in rng.sample(SERVICES, k=min(len(SERVICES), 3 + (i + len(ip)) % 4 + i // 3)):
                findings.append(Finding("shodan", "port", f"{ip}:{port}/tcp", {
                    "ip": ip, "port": port, "transport": "tcp", "product": product, "version": version,
                    "banner": f"{product} {version or ''} banner (demo)", "sources": ["shodan"]}))
        for v in VULNS[: 1 + (i * 5) // scans]:
            findings.append(Finding("shodan", "vuln", v, {"ip": IPS[0], "unverified": True, "sources": ["shodan"]}))

        # e-mails
        for local, role in [("info", True), ("security", True), ("support", True), ("j.doe", False),
                            ("m.rivera", False), ("devops", False)][: 3 + i // 2]:
            findings.append(Finding("crtsh" if role else "hunter", "email", f"{local}@{DEMO_TARGET}", {
                "role_based": role, "on_target_domain": True, "via": "demo data",
                "sources": ["crtsh" if role else "hunter"]}))

        findings.append(Finding("whois", "whois", DEMO_TARGET, {
            "kind": "domain", "registrar": "Example Registrar, Inc.", "created": "2014-03-18T09:12:00Z",
            "updated": "2026-02-01T10:00:00Z", "expires": (now + timedelta(days=210)).isoformat(timespec="seconds"),
            "days_to_expiry": 210, "status": ["client transfer prohibited"], "dnssec": False,
            "nameservers": [f"ns1.{DEMO_TARGET}", f"ns2.{DEMO_TARGET}"], "source_protocol": "rdap",
            "sources": ["whois"]}))

        db.add_findings(scan_id, findings)
        ports = [f for f in findings if f.type == "port"]
        prev_subs = set(names[: 12 + int((i - 1) * (len(names) - 12) / max(1, scans - 1))]) if i else set()
        new = sorted(set(subs) - prev_subs) if i else []
        finished = (started + timedelta(seconds=42)).isoformat(timespec="seconds")
        db.update_scan(scan_id, status="completed", finished_at=finished,
                       summary={
                           "subdomains": len(subs), "certificates": n_certs, "hosts": n_hosts, "ports": len(ports),
                           "unique_ports": len({p.data["port"] for p in ports}),
                           "vulns": 1 + (i * 5) // scans,
                           "emails": 3 + i // 2, "new_subdomains": new, "new_subdomain_count": len(new),
                           "removed_subdomain_count": 0, "first_scan": i == 0, "resolved_ips": IPS[:n_hosts],
                           "sources": {s: {"ok": True, "skipped": False, "error": None, "note": None,
                                           "count": sum(1 for f in findings if f.source == s)}
                                       for s in ("crtsh", "shodan", "whois", "hunter")},
                       })
    return scans


if __name__ == "__main__":
    database = Database(load_settings().db_path)
    count = seed_demo(database)
    print(f"Seeded {count} demo scans for {DEMO_TARGET} into {database.path}")
