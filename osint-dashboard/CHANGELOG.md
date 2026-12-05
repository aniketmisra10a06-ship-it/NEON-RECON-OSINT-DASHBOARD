# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/)

## [Unreleased]

## [0.1.0] - 2026-12-05

### Added
- FastAPI backend with background scans, per-IP rate limiting and strict security headers (CSP, nosniff, frame-deny).
- Collectors: crt.sh (certificates, subdomains, cert e-mails), Shodan API with keyless InternetDB fallback, RDAP with raw
  WHOIS fallback, Hunter.io (optional), `security.txt` (opt-in).
- SQLite storage with scan history, merged/de-duplicated findings, per-scan metric summaries and new-subdomain diffing.
- Neon cyberpunk dashboard: KPI cards with deltas, Chart.js trend/port/certificate/issuer/service charts, filterable tables, JSON/CSV export.
- Demo-data seeder (`python -m app.demo`), Docker image + compose file, Makefile.
- 71 offline tests (pytest, mocked HTTP), ruff linting, GitHub Actions CI, issue/PR templates, Dependabot.

[Unreleased]: https://github.com/YOUR-USERNAME/neon-recon/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/YOUR-USERNAME/neon-recon/releases/tag/v0.1.0
