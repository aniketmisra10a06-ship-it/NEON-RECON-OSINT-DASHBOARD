# REST API

Interactive docs: `GET /docs` (Swagger UI) and `GET /openapi.json`. All responses are JSON and `Cache-Control: no-store`.

| Method & path | Description |
|---|---|
| `GET /api/health` | `{status, version}` |
| `GET /api/config` | Which sources are enabled (booleans only — **never the keys**) |
| `GET /api/stats` | Totals: targets, scans, findings |
| `POST /api/scans` | Start a scan. Body `{"target": "example.com"}` → `202` + scan object. `422` invalid/private target, `429` rate limited |
| `GET /api/scans?target=&limit=` | Recent scans (newest first) |
| `GET /api/scans/{id}` | One scan: `status` (`queued`→`running`→`completed`\|`failed`), `summary`, `error` |
| `DELETE /api/scans/{id}` | Delete a scan and its findings (`204`) |
| `GET /api/scans/{id}/findings?type=` | Findings; `type` ∈ `subdomain certificate host port vuln email whois` |
| `GET /api/scans/{id}/charts` | Pre-aggregated chart series (ports, services, issuers, certificate timeline, …) |
| `GET /api/scans/{id}/export?format=json\|csv` | Download a scan |
| `GET /api/targets` | Distinct targets with scan count and latest scan id |
| `GET /api/targets/{target}/trends?limit=` | Metric time-series across completed scans |

## Scan object

```jsonc
{
  "id": 8, "target": "example.com", "target_type": "domain", "status": "completed",
  "started_at": "2026-12-05T06:49:00+00:00", "finished_at": "2026-12-05T06:49:42+00:00", "error": null,
  "summary": {
    "subdomains": 30, "certificates": 103, "hosts": 3, "ports": 24, "unique_ports": 12, "vulns": 5, "emails": 6,
    "new_subdomains": ["assets.example.com"], "new_subdomain_count": 1, "removed_subdomain_count": 0,
    "first_scan": false, "resolved_ips": ["203.0.113.10"],
    "sources": { "crtsh": {"ok": true, "skipped": false, "error": null, "note": null, "count": 133} }
  }
}
```

## Finding object

```jsonc
{ "source": "shodan", "type": "port", "value": "203.0.113.10:443/tcp",
  "data": { "ip": "203.0.113.10", "port": 443, "product": "nginx", "version": "1.22.1", "banner": "…", "sources": ["shodan"] } }
```

`data.sources` lists every collector that reported the same item (de-duplicated by `type` + `value`).

## Example

```bash
curl -s -X POST localhost:8000/api/scans -H 'content-type: application/json' -d '{"target":"example.com"}'
curl -s localhost:8000/api/scans/1 | jq .status
curl -s "localhost:8000/api/scans/1/findings?type=subdomain" | jq '.[].value'
```
