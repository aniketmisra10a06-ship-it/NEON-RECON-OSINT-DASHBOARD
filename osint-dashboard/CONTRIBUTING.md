# Contributing to NEON//RECON

Thanks for helping out! This guide gets you from clone to pull request.

## Setup

```bash
git clone https://github.com/YOUR-USERNAME/neon-recon.git
cd neon-recon
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
make check        # ruff + pytest — must pass before you open a PR
make demo && make dev   # explore the UI with fictional data
```

## Ground rules

1. **Passive only.** Collectors must read *already-public* data from third-party sources. No port scanning, brute-forcing,
   credential testing, crawling the target, or anything that sends probing traffic to the target. The only direct request
   to a target is the opt-in `security.txt` fetch; new direct requests need a maintainer-approved issue first.
2. **Treat upstream data as hostile.** Anything from crt.sh/Shodan/WHOIS can contain attacker-controlled text. In the UI use
   `textContent` / the `h()` helper — **never `innerHTML`**. Keep the CSP strict (no inline scripts or styles).
3. **Never leak secrets.** API keys go in query params only inside collectors; errors must go through `safe_error()` so URLs
   (and thus keys) are never stored. Add a test when you add a keyed source.
4. **Fail soft.** A collector returns `CollectorResult(error=...)` instead of raising; one broken source must not fail the scan.
5. **Offline tests.** Mock HTTP with `httpx.MockTransport` (see `tests/test_collectors.py`). CI must not need network access or keys.
6. **No telemetry**, no hidden network calls, no CDN assets (Chart.js is vendored).

## Adding a data source

```python
# app/collectors/mysource.py
class MySourceCollector:
    name = "mysource"

    def __init__(self, client: httpx.AsyncClient, settings: Settings): ...

    async def collect(self, target: Target) -> CollectorResult:
        if target.kind != "domain":
            return CollectorResult(self.name, skipped=True, note="needs a domain")
        ...
        return CollectorResult(self.name, [Finding(self.name, "subdomain", "a.example.com", {...})])
```

1. Use the existing finding types (`subdomain | certificate | host | port | vuln | email | whois`) so charts and tables work
   automatically; a new type needs a tab in `app/static/js/app.js` and a chart in `app/charts.py`.
2. Register it in `default_collectors()` in `app/collectors/__init__.py`.
3. Document any new env var in `.env.example`, the README table and `docs/ARCHITECTURE.md`.
4. Add tests: happy path, error path (no secret in the message), and "skipped" path.

## Pull requests

- Small, focused PRs with a clear description; link the issue.
- Conventional-style titles help (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Update `CHANGELOG.md` under **Unreleased**.
- UI changes: attach a screenshot (use demo data — never real targets).
- CI (ruff + pytest on Python 3.10–3.13) must be green.

## Style

- Python: `ruff` (config in `pyproject.toml`), type hints on public functions, 120-column limit.
- JS/CSS: no build step, no frameworks; keep `app.js` dependency-free apart from the vendored Chart.js.

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE) and that you will follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
