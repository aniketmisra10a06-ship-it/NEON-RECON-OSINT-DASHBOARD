import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from app import service as service_module
from app.collectors.base import CollectorResult
from app.db import Finding
from app.main import create_app
from tests.conftest import SECRET


class FakeCollector:
    def __init__(self, name, findings=None, error=None, skipped=False):
        self.name, self._f, self._e, self._s = name, findings or [], error, skipped

    async def collect(self, target):
        return CollectorResult(self.name, list(self._f), error=self._e, skipped=self._s)


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    async def fake_resolve(host):
        return ["203.0.113.10"]

    monkeypatch.setattr(service_module, "resolve_public_ips", fake_resolve)


def make_client(settings, collectors):
    app = create_app(settings, collectors_factory=lambda client, s: collectors() if callable(collectors) else collectors)
    return TestClient(app)


def wait_done(client, scan_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("completed", "failed"):
            return scan
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def good_collectors(extra_sub=None):
    subs = [Finding("crtsh", "subdomain", "www.example.com", {"first_seen": "2025-01-01"})]
    if extra_sub:
        subs.append(Finding("crtsh", "subdomain", extra_sub, {}))
    return [
        FakeCollector("crtsh", subs + [Finding("crtsh", "certificate", "1", {"issuer": "LE", "not_before": "2026-01-01"}),
                                       Finding("crtsh", "email", "info@example.com", {"role_based": True})]),
        FakeCollector("shodan", [Finding("shodan", "subdomain", "www.example.com", {"x": 1}),
                                 Finding("shodan", "host", "203.0.113.10", {}),
                                 Finding("shodan", "port", "203.0.113.10:80/tcp", {"ip": "203.0.113.10", "port": 80}),
                                 Finding("shodan", "vuln", "CVE-2021-41773", {})]),
        FakeCollector("hunter", skipped=True),
    ]


def test_full_scan_flow_merge_and_trend(settings):
    seq = iter([good_collectors(), good_collectors(extra_sub="new.example.com")])
    with make_client(settings, lambda: next(seq)) as client:
        r = client.post("/api/scans", json={"target": "https://WWW.Example.com/login?x=1"})
        assert r.status_code == 202 and r.json()["target"] == "www.example.com"
        first = wait_done(client, r.json()["id"])
        assert first["status"] == "completed"
        s = first["summary"]
        assert (s["subdomains"], s["certificates"], s["ports"], s["vulns"], s["emails"], s["hosts"]) == (1, 1, 1, 1, 1, 1)
        assert s["first_scan"] is True and s["sources"]["hunter"]["skipped"] is True

        subs = client.get(f"/api/scans/{first['id']}/findings", params={"type": "subdomain"}).json()
        assert subs[0]["data"]["sources"] == ["crtsh", "shodan"]  # merged across collectors
        assert subs[0]["data"]["first_seen"] == "2025-01-01" and subs[0]["data"]["x"] == 1  # gaps filled

        second = wait_done(client, client.post("/api/scans", json={"target": "www.example.com"}).json()["id"])
        assert second["summary"]["new_subdomains"] == ["new.example.com"]
        assert second["summary"]["first_scan"] is False

        t = client.get("/api/targets/www.example.com/trends").json()
        assert t["series"]["subdomains"] == [1, 2] and t["new_subdomains"] == [0, 1]
        charts = client.get(f"/api/scans/{second['id']}/charts").json()
        assert charts["ports"]["labels"] == ["80"]
        assert client.get("/api/targets").json()[0]["scans"] == 2
        assert client.get("/api/stats").json()["scans"] == 2


def test_all_collectors_failing_marks_scan_failed_and_redacts_keys(settings):
    s = replace(settings, shodan_api_key=SECRET)
    collectors = [FakeCollector("crtsh", error=f"boom {SECRET}"), FakeCollector("shodan", error="HTTP 500")]
    with make_client(s, collectors) as client:
        scan = wait_done(client, client.post("/api/scans", json={"target": "example.com"}).json()["id"])
    assert scan["status"] == "failed"
    assert SECRET not in str(scan) and "***" in scan["error"]


def test_a_crashing_collector_does_not_sink_the_scan(settings):
    class Crashy:
        name = "crashy"

        async def collect(self, target):
            raise RuntimeError(f"kaboom {SECRET}")

    s = replace(settings, shodan_api_key=SECRET)
    with make_client(s, [Crashy(), FakeCollector("crtsh", [Finding("crtsh", "subdomain", "a.example.com", {})])]) as c:
        scan = wait_done(c, c.post("/api/scans", json={"target": "example.com"}).json()["id"])
    assert scan["status"] == "completed"
    assert scan["summary"]["sources"]["crashy"]["error"].count(SECRET) == 0


@pytest.mark.parametrize("bad", ["localhost", "127.0.0.1", "10.0.0.5", "not a domain", "foo", "x.local", "169.254.169.254"])
def test_rejects_private_and_invalid_targets(settings, bad):
    with make_client(settings, []) as client:
        assert client.post("/api/scans", json={"target": bad}).status_code == 422


def test_rate_limit(settings):
    with make_client(replace(settings, rate_limit_per_minute=2), good_collectors) as client:
        codes = [client.post("/api/scans", json={"target": "example.com"}).status_code for _ in range(3)]
    assert codes == [202, 202, 429]


def test_404s_and_delete(settings):
    with make_client(settings, good_collectors) as client:
        assert client.get("/api/scans/999").status_code == 404
        assert client.get("/api/scans/999/findings").status_code == 404
        assert client.delete("/api/scans/999").status_code == 404
        sid = wait_done(client, client.post("/api/scans", json={"target": "example.com"}).json()["id"])["id"]
        assert client.get(f"/api/scans/{sid}/findings", params={"type": "bogus"}).status_code == 422
        assert client.delete(f"/api/scans/{sid}").status_code == 204
        assert client.get(f"/api/scans/{sid}").status_code == 404


def test_export_json_and_csv_injection_guard(settings):
    evil = [FakeCollector("crtsh", [Finding("crtsh", "subdomain", "=HYPERLINK(\"http://evil\")", {}),
                                    Finding("crtsh", "subdomain", "ok.example.com", {})])]
    with make_client(settings, evil) as client:
        sid = wait_done(client, client.post("/api/scans", json={"target": "example.com"}).json()["id"])["id"]
        j = client.get(f"/api/scans/{sid}/export", params={"format": "json"})
        assert j.headers["content-disposition"].startswith("attachment") and len(j.json()["findings"]) == 2
        csv_text = client.get(f"/api/scans/{sid}/export", params={"format": "csv"}).text
        assert "'=HYPERLINK" in csv_text and ",=HYPERLINK" not in csv_text
        assert client.get(f"/api/scans/{sid}/export", params={"format": "xml"}).status_code == 422


def test_static_dashboard_and_security_headers(settings):
    with make_client(settings, []) as client:
        r = client.get("/")
        assert r.status_code == 200 and "NEON//RECON" in r.text
        assert "script-src 'self'" in r.headers["content-security-policy"]
        assert "'unsafe-inline'" not in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
        assert client.get("/static/js/vendor/chart.umd.js").status_code == 200
        cfg = client.get("/api/config").json()
        assert cfg["shodan_api_key"] is False and "SECRET" not in str(cfg)
        assert client.get("/api/health").json()["status"] == "ok"
        assert client.get("/api/scans").headers["cache-control"] == "no-store"


def test_config_endpoint_never_exposes_keys(settings):
    with make_client(replace(settings, shodan_api_key=SECRET, hunter_api_key=SECRET), []) as client:
        body = client.get("/api/config")
        assert body.json()["shodan_api_key"] is True and SECRET not in body.text
