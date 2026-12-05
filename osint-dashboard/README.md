 <img width="300" height="300" alt="logo-icon" src="https://github.com/user-attachments/assets/85a6cd49-ac59-41e2-ad30-            5ae9f3ecb801" />


# ⚡ NEON//RECON

**A passive OSINT dashboard with a neon cyberpunk UI.** Point it at a domain or IP and it aggregates what the
public internet already knows — certificates & subdomains, exposed ports & services, registration data and
exposed e-mail addresses — stores every scan in SQLite, and charts how the attack surface changes over time.

[![CI](https://github.com/YOUR-USERNAME/neon-recon/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR-USERNAME/neon-recon/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-00fff7.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-ff2bd6)
![FastAPI](https://img.shields.io/badge/FastAPI-async-9d4dff)

![NEON//RECON dashboard](docs/screenshot.png)

> **Screenshots use fictional demo data** (`python -m app.demo`) for the made-up domain `acme-corp.example`.

## Features

| | |
|---|---|
| 🔐 **Certificates & subdomains** | Certificate Transparency search via **crt.sh**: every certificate, issuer, validity window, and every hostname ever named on one. Wildcards flagged. |
| 🛰️ **Exposed services** | **Shodan** host data (ports, products, versions, banners, CVEs) with an API key — or the free keyless **Shodan InternetDB** fallback. Nothing is ever scanned; Shodan returns what it already indexed. |
| 📇 **WHOIS / RDAP** | Registrar, creation/expiry dates (with days-left), nameservers, DNSSEC, status. Uses **RDAP** and falls back to raw **WHOIS (port 43)**. IP targets get network/CIDR/country. |
| ✉️ **Exposed e-mail addresses** | Harvested from certificate identities, registration contacts, optional **Hunter.io**, and (opt-in) the target's `security.txt`. Flagged *role-based* vs *personal* and *target domain* vs *third party*; sources merged. |
| 📈 **Trends** | Every scan is stored. Line charts show subdomains, ports, CVEs, e-mails and certificates over time; each KPI shows the delta vs. the previous scan, and new subdomains are highlighted. |
| 🗃️ **SQLite** | One file, no server. Export any scan as **JSON** or **CSV**. |
| 🎛️ **Cyberpunk UI** | Dark neon theme, animated synthwave grid, scanlines, glitch logo, Chart.js charts, filterable tables. Responsive; honours `prefers-reduced-motion`. |
| 🔒 **Safe by design** | Public targets only, strict CSP, XSS-safe rendering of third-party data, API keys never logged or returned, rate limiting, localhost binding by default. |

<details>
<summary><b>More screenshots</b></summary>

![Tables](docs/screenshot-tables.png)

<img src="docs/screenshot-mobile.png" alt="Mobile layout" width="320">

</details>

## ⚠️ Responsible use

NEON//RECON only uses **passive, public-source** data — it never port-scans, brute-forces, or probes the target
(the single, **opt-in, off-by-default** exception is fetching the target's own public `/.well-known/security.txt`).
Even so, aggregating information about someone is not harmless. Use it for:

- assessing **your own** assets or those you're **authorised** to assess (pentest/bug bounty scope, client work),
- defensive attack-surface monitoring and brand protection,
- education and research on public data.

Do **not** use it to stalk, harass or profile individuals, or to target systems you have no permission to assess.
You are responsible for complying with the law and with each data provider's terms of service.
See [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).

## Quick start

```bash
git clone https://github.com/YOUR-USERNAME/neon-recon.git
cd neon-recon
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env          # optional: add SHODAN_API_KEY / HUNTER_API_KEY
python -m app.demo            # optional: load fictional demo data
set -a && source .env && set +a
python -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>, type a domain, hit **INITIATE SCAN**. (Press `/` to focus the input.)

Or with Docker:

```bash
cp .env.example .env
docker compose up --build        # → http://127.0.0.1:8000
```

`make install | run | demo | test | lint | check` are available too.

## Configuration

All settings are environment variables (see [`.env.example`](.env.example)).

| Variable | Default | Purpose |
|---|---|---|
| `SHODAN_API_KEY` | – | Full Shodan host data. Without it, keyless **InternetDB** is used. |
| `HUNTER_API_KEY` | – | Enables Hunter.io e-mail discovery. |
| `OSINT_CONTACT_TARGET_DIRECTLY` | `false` | Also fetch the target's `security.txt` (a direct request to the target). |
| `OSINT_DB_PATH` | `data/osint.db` | SQLite file. |
| `OSINT_RATE_LIMIT_PER_MINUTE` | `10` | New scans per client IP per minute. |
| `OSINT_MAX_CONCURRENT_SCANS` | `2` | Parallel scans. |
| `OSINT_HTTP_TIMEOUT` / `OSINT_COLLECTOR_TIMEOUT` | `20` / `90` | Seconds. |

Header pills in the UI show which sources are active.

## How it works

```
 browser ──► FastAPI ──► ScanService ──┬─► crt.sh        certificates, subdomains, cert e-mails
   ▲            │                      ├─► Shodan / InternetDB   hosts, ports, services, CVEs
   │            │   background task    ├─► RDAP → WHOIS  registration data, contact e-mails
   │            ▼                      ├─► Hunter.io     (optional) e-mails
 Chart.js    SQLite ◄── merge + diff ──┴─► security.txt   (opt-in) contacts
```

1. `POST /api/scans` validates the target (public domains/IPs only) and queues a background scan.
2. Collectors run **concurrently**; each fails independently (a flaky crt.sh doesn't sink the scan) with timeouts and retries.
3. Findings are **merged and de-duplicated** (each item remembers which sources reported it), stored, and summarised into metrics.
4. The summary is diffed against the previous completed scan → *new subdomains*, deltas, trend lines.

Deeper dive: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · REST reference: [docs/API.md](docs/API.md) (also live at `/docs` — Swagger UI).

## Project layout

```
app/
├── main.py            FastAPI app factory, routes, security headers, rate limiter
├── service.py         scan orchestration, merge/dedupe, summary + diff
├── db.py              SQLite storage (scans, findings)
├── charts.py          findings → Chart.js series
├── validators.py      target parsing/validation, public-IP-only DNS helper
├── config.py          environment settings
├── demo.py            fictional demo-data seeder
├── collectors/        crtsh.py · shodan.py · whois_rdap.py · emails.py
└── static/            index.html · css/ · js/ (Chart.js is vendored — no CDN)
tests/                 pytest suite (all HTTP mocked — no network needed)
docs/                  architecture, API, responsible use, screenshots
.github/               CI, issue/PR templates, Dependabot
```

## Development

```bash
pip install -r requirements-dev.txt
make check          # ruff + pytest (71 tests, fully offline)
make dev            # auto-reload server
```

Adding a data source = one class with `name` and `async collect(target) -> CollectorResult`, registered in
[`app/collectors/__init__.py`](app/collectors/__init__.py). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security notes

- **No authentication.** The dashboard binds to `127.0.0.1` by default and spends your API quotas — don't expose it
  to the internet without a reverse proxy that adds authentication (e.g. HTTP basic auth, OAuth proxy, VPN).
- Third-party data is untrusted: the UI builds DOM with `textContent` only, a strict CSP (`script-src 'self'`, no inline) is
  sent, and CSV exports neutralise spreadsheet-formula injection.
- API keys live only in the environment; they are redacted from stored errors and never returned by the API.
- Targets are restricted to public IPs/domains (no loopback, RFC 1918, link-local, `.local`, …).
- Reports: [SECURITY.md](SECURITY.md).

## Limitations

- Data is only as fresh and complete as the upstream sources (crt.sh can be slow or rate-limited; Shodan only knows what it crawled).
- Shodan CVEs are **banner/CPE-based and unverified** — treat as leads, not confirmed vulnerabilities.
- RDAP/WHOIS contact data is often redacted (GDPR); expect few registrant e-mails.
- Only the apex domain's resolved IPs are looked up in Shodan (subdomain IPs are not expanded).
- The test suite mocks all upstream APIs; response formats can change — please open an issue if a source breaks.

## Roadmap

- [ ] Optional authentication (token / basic auth)
- [ ] Scheduled re-scans + change alerts (webhook / e-mail)
- [ ] Resolve and enrich subdomain IPs, ASN/GeoIP map
- [ ] More sources: SecurityTrails, Censys, GitHub code search, breach-check APIs
- [ ] PDF/HTML report export

## Contributing

PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE). Chart.js is bundled under its own MIT license (`app/static/js/vendor/LICENSE-chartjs.md`).
Data from crt.sh, Shodan, RDAP registries and Hunter.io is subject to those services' terms.
