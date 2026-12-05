# Architecture

```
 static UI (HTML/CSS/vanilla JS + vendored Chart.js)
        │  fetch JSON
        ▼
 FastAPI (app/main.py) ── rate limiter · CSP & security headers · validation (app/validators.py)
        │  POST /api/scans → create row → asyncio background task
        ▼
 ScanService (app/service.py)
   1. resolve target → public IPs only
   2. run collectors concurrently (per-collector timeout; exceptions become result.error)
   3. merge + de-duplicate findings by (type, value), remember sources
   4. compute summary metrics; diff subdomains vs previous completed scan
   5. status = completed | failed (failed only if every collector that ran errored)
        │
        ▼
 SQLite (app/db.py)  scans(id,target,status,…,summary JSON)   findings(scan_id,source,type,value,data JSON)
```

## Collectors (`app/collectors/`)

| Collector | Upstream | Finding types | Notes |
|---|---|---|---|
| `crtsh` | `crt.sh/?q=%.domain&output=json` | certificate, subdomain, email | 3 attempts (crt.sh often 502/503); max 500 certificates stored (all subdomains kept) |
| `shodan` | `api.shodan.io/shodan/host/{ip}` or keyless `internetdb.shodan.io/{ip}` | host, port, vuln | ≤5 IPs per target; 404 = nothing indexed (not an error) |
| `whois` | `rdap.org` → registry RDAP; fallback IANA→registry WHOIS (port 43) | whois, email | parser tolerant of redacted vCards |
| `hunter` | `api.hunter.io/v2/domain-search` | email | needs `HUNTER_API_KEY`, otherwise *skipped* |
| `securitytxt` | `https://target/.well-known/security.txt` | email | **opt-in**; redirects not followed |

Contract: `async collect(target) -> CollectorResult(source, findings, error, skipped, note, meta)`. Collectors never raise for
expected failures and use `safe_error()` so URLs (which may contain API keys) are never stored. `ScanService` additionally
redacts configured secrets from any error text.

## Data model

`findings.type` ∈ `subdomain | certificate | host | port | vuln | email | whois`; `data` is a per-type JSON object (see
`docs/API.md`). `scans.summary` holds counts (`subdomains`, `certificates`, `hosts`, `ports`, `vulns`, `emails`),
`new_subdomains`, and per-source status — so trend charts are a cheap query over `scans`, not over millions of findings.

## Frontend

No build step. `index.html` + `css/style.css` + `js/app.js` (+ `fx.js` ambient canvas). `app.js` builds DOM through an `h()`
helper that only uses `textContent`/`setAttribute`, so hostile certificate names or banners can't inject markup. The CSP
(`default-src 'self'`, no inline script/style) is a second line of defence. Chart.js 4 is vendored under `static/js/vendor/`.

## Security model

- Only public targets (`validators.parse_target`): rejects private/loopback/link-local IPs and internal TLDs.
- Per-IP rate limit on scan creation (in-memory; use a reverse proxy for multi-process deployments).
- CSV export prefixes cells starting with `= + - @` to prevent spreadsheet formula injection.
- No authentication by design (local tool). Put it behind an authenticating proxy if you expose it.

## Testing

`pytest` with `httpx.MockTransport` for every upstream; DNS resolution is monkeypatched. The API tests drive the real FastAPI
app through `TestClient` with fake collectors to cover scheduling, merging, diffs, failure handling, rate limiting and headers.
