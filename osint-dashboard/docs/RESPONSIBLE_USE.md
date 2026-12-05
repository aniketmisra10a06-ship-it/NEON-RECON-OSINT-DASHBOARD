# Responsible use

NEON//RECON is a **passive** reconnaissance aggregator. It is designed for defenders, researchers and authorised testers.

## What it does — and doesn't — touch

| Source | Contacted | Sends the target…                       |
|---|---|---|
| crt.sh | crt.sh | nothing (only crt.sh sees the domain you query) |
| Shodan / InternetDB | shodan.io | nothing; Shodan returns data it already crawled |
| RDAP / WHOIS | rdap.org, registry RDAP/WHOIS servers | nothing |
| Hunter.io *(optional)* | hunter.io | nothing |
| security.txt *(opt-in, off by default)* | **the target's web server** | a single `GET /.well-known/security.txt` |

DNS resolution of the target's own hostname is also performed once per scan to find the IPs to look up.
The third-party services you query will see the domains/IPs you search for — consider this when the target itself is sensitive.

## Good uses

- Inventory and monitor **your own** external attack surface
- Scoping an **authorised** assessment or bug-bounty programme
- Brand protection: spotting unexpected certificates / subdomains
- Teaching OSINT and certificate-transparency concepts

## Not acceptable

- Profiling, stalking or harassing individuals (e-mail addresses are personal data)
- Assessing systems you are not authorised to test, or using results to facilitate intrusion
- Violating the terms of the data providers (crt.sh, Shodan, Hunter.io, registries)
- Bulk-harvesting e-mail addresses for spam or phishing

## Legal & privacy notes

- E-mail addresses and registrant data can be **personal data** (GDPR/CCPA). Store only what you need, restrict access to
  the SQLite file, and delete scans (`DELETE` button / `DELETE /api/scans/{id}`) when no longer needed.
- Shodan CVE hints are **unverified**; do not present them as confirmed vulnerabilities.
- Laws differ by jurisdiction; you are responsible for your own use.
