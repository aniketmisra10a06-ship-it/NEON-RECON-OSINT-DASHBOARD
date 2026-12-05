# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**
Use GitHub's private reporting: **Security → Advisories → "Report a vulnerability"**.
(Maintainers: you may add a security contact e-mail here.)

Include a description, impact, reproduction steps and affected version. Expect an acknowledgement within 3 business days.

## In scope

- XSS or HTML injection through data returned by upstream sources (certificate names, banners, WHOIS fields…)
- SSRF / ability to make the server contact private, loopback or link-local addresses
- Leakage of API keys (logs, stored errors, API responses, exports)
- SQL injection, path traversal, CSV/formula injection in exports
- Bypass of target validation or rate limiting
- Denial of service from a single crafted request

## Out of scope

- The dashboard having **no built-in authentication** — this is documented; run it on localhost or behind an authenticating reverse proxy
- Findings that require a malicious local user with shell access
- Inaccuracies in third-party data (crt.sh, Shodan, …)

## Hardening checklist for operators

- Keep the default `127.0.0.1` binding, or put an authenticating reverse proxy (TLS + auth) in front
- Keep `.env` out of version control; use least-privilege API keys
- Leave `OSINT_CONTACT_TARGET_DIRECTLY=false` unless you are authorised to touch the target
- The SQLite database may contain reconnaissance results — protect and rotate it like any sensitive data
