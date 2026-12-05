from app.charts import scan_charts, trend_series
from app.db import Finding


def test_scan_lifecycle_and_cascade(db):
    sid = db.create_scan("example.com", "domain")
    assert db.get_scan(sid)["status"] == "queued"
    db.add_findings(sid, [Finding("crtsh", "subdomain", "a.example.com", {"x": 1}),
                          Finding("crtsh", "email", "a@example.com", {})])
    db.update_scan(sid, status="completed", summary={"subdomains": 1}, finished=True)
    scan = db.get_scan(sid)
    assert scan["status"] == "completed" and scan["summary"] == {"subdomains": 1} and scan["finished_at"]
    assert [f["value"] for f in db.get_findings(sid, "subdomain")] == ["a.example.com"]
    assert db.get_findings(sid, "subdomain")[0]["data"] == {"x": 1}
    assert db.stats() == {"targets": 1, "scans": 1, "findings": 2}

    assert db.delete_scan(sid) is True
    assert db.get_findings(sid) == []  # ON DELETE CASCADE
    assert db.delete_scan(sid) is False


def test_trend_is_chronological_and_only_completed(db):
    ids = [db.create_scan("example.com", "domain", started_at=f"2026-01-0{d}T00:00:00+00:00") for d in (3, 1, 2)]
    for i in ids:
        db.update_scan(i, status="completed", summary={"subdomains": i})
    failed = db.create_scan("example.com", "domain", started_at="2026-01-09T00:00:00+00:00")
    db.update_scan(failed, status="failed")
    db.create_scan("other.com", "domain")

    trend = db.trend("example.com")
    assert [s["started_at"][:10] for s in trend] == ["2026-01-01", "2026-01-02", "2026-01-03"]
    series = trend_series(trend)
    assert series["series"]["subdomains"] == [ids[1], ids[2], ids[0]]
    assert db.previous_completed_scan("example.com", ids[2])["id"] == ids[1]
    assert {t["target"] for t in db.list_targets()} == {"example.com", "other.com"}


def test_chart_aggregation():
    findings = [
        {"type": "port", "value": "1:80/tcp", "data": {"port": 80, "product": "nginx"}},
        {"type": "port", "value": "2:80/tcp", "data": {"port": 80, "product": None}},
        {"type": "port", "value": "2:22/tcp", "data": {"port": 22, "product": "OpenSSH"}},
        {"type": "certificate", "value": "1", "data": {"issuer": "Let's Encrypt", "not_before": "2026-01-15"}},
        {"type": "certificate", "value": "2", "data": {"issuer": "Let's Encrypt", "not_before": "2026-01-20"}},
        {"type": "certificate", "value": "3", "data": {"issuer": "DigiCert", "not_before": "2026-02-01"}},
        {"type": "email", "value": "info@x.com", "data": {"role_based": True}},
        {"type": "email", "value": "bob@x.com", "data": {"role_based": False}},
    ]
    c = scan_charts(findings)
    assert c["ports"]["labels"][0] == "80" and c["ports"]["values"][0] == 2
    assert "unidentified" in c["services"]["labels"]
    assert c["issuers"] == {"labels": ["Let's Encrypt", "DigiCert"], "values": [2, 1]}
    assert c["cert_timeline"] == {"labels": ["2026-01", "2026-02"], "values": [2, 1]}
    assert dict(zip(c["email_kinds"]["labels"], c["email_kinds"]["values"], strict=True)) == {
        "role-based": 1, "personal": 1}
