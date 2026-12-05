import asyncio
from dataclasses import replace

import httpx

from app.collectors import whois_rdap
from app.collectors.crtsh import CrtShCollector, short_issuer
from app.collectors.emails import HunterCollector, SecurityTxtCollector
from app.collectors.shodan import ShodanCollector
from app.collectors.whois_rdap import WhoisCollector, parse_raw_whois, parse_rdap_domain
from app.validators import Target
from tests.conftest import SECRET


def run(coro):
    return asyncio.run(coro)


def make_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)


def by_type(result, t):
    return [f for f in result.findings if f.type == t]


# ------------------------------------------------------------------------ crt.sh
CRT_ROWS = [
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "common_name": "www.example.com",
     "name_value": "www.example.com\n*.example.com\nadmin@example.com", "not_before": "2026-01-01T00:00:00",
     "not_after": "2026-04-01T00:00:00", "entry_timestamp": "2026-01-01T01:00:00.1"},
    {"id": 2, "issuer_name": "C=GB, O=Sectigo Limited, CN=Sectigo RSA", "common_name": "api.example.com",
     "name_value": "api.example.com\nunrelated.org\nWWW.example.com", "not_before": "2025-06-01T00:00:00",
     "not_after": "2026-06-01T00:00:00", "entry_timestamp": "2025-06-01T01:00:00.1"},
    {"id": 2, "issuer_name": "dup", "common_name": "dup", "name_value": "dup.example.com",
     "not_before": "2025-06-01T00:00:00", "not_after": "2026-06-01T00:00:00", "entry_timestamp": ""},
]


def test_short_issuer():
    assert short_issuer("C=US, O=Let's Encrypt, CN=R3") == "Let's Encrypt"
    assert short_issuer("CN=Only Common Name") == "Only Common Name"
    assert short_issuer("") == "unknown"


def test_crtsh_parses_certs_subdomains_and_emails(settings):
    seen = {}

    def handler(req: httpx.Request):
        seen["q"] = req.url.params["q"]
        return httpx.Response(200, json=CRT_ROWS)

    res = run(CrtShCollector(make_client(handler), settings).collect(Target("example.com", "domain")))
    assert res.error is None and seen["q"] == "%.example.com"
    subs = {f.value: f for f in by_type(res, "subdomain")}
    assert set(subs) == {"example.com", "www.example.com", "api.example.com"}  # unrelated.org / dup id ignored
    assert subs["example.com"].data["wildcard"] is True
    assert subs["www.example.com"].data["cert_count"] == 2
    assert subs["www.example.com"].data["first_seen"] == "2025-06-01"
    certs = by_type(res, "certificate")
    assert [c.value for c in certs] == ["1", "2"]  # newest first, duplicate id dropped
    assert certs[0].data["issuer"] == "Let's Encrypt"
    emails = by_type(res, "email")
    assert [(e.value, e.data["role_based"], e.data["on_target_domain"]) for e in emails] == [
        ("admin@example.com", True, True)]
    assert res.meta["certificates_total"] == 2


def test_crtsh_retries_then_succeeds(settings):
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else httpx.Response(200, json=[])

    res = run(CrtShCollector(make_client(handler), settings).collect(Target("example.com", "domain")))
    assert res.error is None and len(calls) == 3


def test_crtsh_gives_up_with_safe_error(settings):
    res = run(CrtShCollector(make_client(lambda r: httpx.Response(503)), settings)
              .collect(Target("example.com", "domain")))
    assert res.error == "HTTP 503 from crt.sh"


def test_crtsh_html_error_page_is_an_error_not_a_crash(settings):
    res = run(CrtShCollector(make_client(lambda r: httpx.Response(200, text="<html>overloaded</html>")), settings)
              .collect(Target("example.com", "domain")))
    assert res.error


def test_crtsh_skips_ip_targets(settings):
    res = run(CrtShCollector(make_client(lambda r: httpx.Response(500)), settings).collect(Target("8.8.8.8", "ip")))
    assert res.skipped


def test_crtsh_caps_stored_certificates(settings):
    rows = [{"id": i, "issuer_name": "O=X", "name_value": f"s{i}.example.com", "not_before": f"2026-01-{i % 28 + 1:02d}"}
            for i in range(1, 40)]
    s = replace(settings, max_certificates_stored=10)
    res = run(CrtShCollector(make_client(lambda r: httpx.Response(200, json=rows)), s)
              .collect(Target("example.com", "domain")))
    assert len(by_type(res, "certificate")) == 10 and res.meta["certificates_total"] == 39
    assert len(by_type(res, "subdomain")) == 39  # subdomains are never truncated


# ------------------------------------------------------------------------ Shodan
SHODAN_HOST = {
    "org": "Example Hosting", "isp": "EH", "os": "Linux", "country_name": "Germany", "hostnames": ["www.example.com"],
    "tags": ["cloud"], "last_update": "2026-11-30T10:00:00", "vulns": ["CVE-2021-41773", "!CVE-2019-0001"],
    "data": [
        {"port": 80, "transport": "tcp", "product": "Apache httpd", "version": "2.4.49", "data": "HTTP/1.1 200 OK\r\n",
         "vulns": {"CVE-2021-41773": {}}},
        {"port": 53, "transport": "udp", "data": ""},
    ],
}


def test_shodan_api_mode(settings):
    s = replace(settings, shodan_api_key=SECRET)
    seen = {}

    def handler(req):
        seen["key"] = req.url.params.get("key")
        return httpx.Response(200, json=SHODAN_HOST)

    res = run(ShodanCollector(make_client(handler), s).collect(Target("example.com", "domain", ips=["203.0.113.5"])))
    assert seen["key"] == SECRET and res.meta["mode"] == "api"
    assert [f.value for f in by_type(res, "port")] == ["203.0.113.5:80/tcp", "203.0.113.5:53/udp"]
    assert by_type(res, "port")[0].data["product"] == "Apache httpd"
    assert {f.value for f in by_type(res, "vuln")} == {"CVE-2021-41773", "CVE-2019-0001"}
    assert by_type(res, "host")[0].data["country"] == "Germany"


def test_shodan_error_never_leaks_api_key(settings):
    s = replace(settings, shodan_api_key=SECRET)
    res = run(ShodanCollector(make_client(lambda r: httpx.Response(401)), s)
              .collect(Target("example.com", "domain", ips=["203.0.113.5"])))
    assert res.error and "401" in res.error and SECRET not in res.error


def test_shodan_internetdb_fallback_without_key(settings):
    doc = {"cpes": ["cpe:/a:nginx:nginx"], "hostnames": ["a.example.com"], "ip": "203.0.113.5",
           "ports": [80, 443], "tags": [], "vulns": ["CVE-2021-23017", "not-a-cve"]}
    urls = []

    def handler(req):
        urls.append(str(req.url))
        return httpx.Response(200, json=doc)

    res = run(ShodanCollector(make_client(handler), settings).collect(Target("example.com", "domain", ips=["203.0.113.5"])))
    assert urls == ["https://internetdb.shodan.io/203.0.113.5"] and res.meta["mode"] == "internetdb"
    assert len(by_type(res, "port")) == 2 and [f.value for f in by_type(res, "vuln")] == ["CVE-2021-23017"]


def test_shodan_404_means_nothing_indexed_and_no_ips_is_skipped(settings):
    res = run(ShodanCollector(make_client(lambda r: httpx.Response(404)), settings)
              .collect(Target("example.com", "domain", ips=["203.0.113.5"])))
    assert res.error is None and res.findings == []
    assert run(ShodanCollector(make_client(lambda r: httpx.Response(500)), settings)
               .collect(Target("example.com", "domain"))).skipped


# ----------------------------------------------------------------------- WHOIS / RDAP
RDAP_DOC = {
    "events": [{"eventAction": "registration", "eventDate": "2010-05-01T00:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2099-05-01T00:00:00Z"},
               {"eventAction": "last changed", "eventDate": "2026-05-01T00:00:00Z"}],
    "status": ["client transfer prohibited"],
    "nameservers": [{"ldhName": "NS2.EXAMPLE.COM"}, {"ldhName": "ns1.example.com"}],
    "secureDNS": {"delegationSigned": True},
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]],
                  "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "Abuse@registrar.example"]]]}]},
                 {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED"],
                                                                    ["email", {}, "text", "owner@example.com"]]]}],
}


def test_rdap_parser():
    data, emails = parse_rdap_domain(RDAP_DOC)
    assert data["registrar"] == "Example Registrar, Inc." and data["dnssec"] is True
    assert data["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert data["created"].startswith("2010") and data["days_to_expiry"] > 365
    assert emails == {"abuse@registrar.example", "owner@example.com"}


def test_whois_collector_rdap_path(settings):
    res = run(WhoisCollector(make_client(lambda r: httpx.Response(200, json=RDAP_DOC)), settings)
              .collect(Target("example.com", "domain")))
    assert res.error is None and by_type(res, "whois")[0].data["source_protocol"] == "rdap"
    emails = {e.value: e.data["on_target_domain"] for e in by_type(res, "email")}
    assert emails == {"abuse@registrar.example": False, "owner@example.com": True}


def test_whois_falls_back_to_port_43(settings, monkeypatch):
    raw = ("Domain Name: EXAMPLE.COM\nRegistrar: Raw Registrar\nCreation Date: 2001-01-01T00:00:00Z\n"
           "Registry Expiry Date: 2099-01-01T00:00:00Z\nName Server: NS1.EXAMPLE.COM\nName Server: ns2.example.com\n"
           "Registrar Abuse Contact Email: abuse@rawreg.example\n")
    monkeypatch.setattr(whois_rdap, "raw_whois", lambda d: raw)
    res = run(WhoisCollector(make_client(lambda r: httpx.Response(500)), settings)
              .collect(Target("example.com", "domain")))
    d = by_type(res, "whois")[0].data
    assert d["source_protocol"] == "whois" and d["registrar"] == "Raw Registrar"
    assert d["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert by_type(res, "email")[0].value == "abuse@rawreg.example"
    assert parse_raw_whois("")[0]["nameservers"] == []


def test_whois_reports_error_when_everything_fails(settings, monkeypatch):
    def boom(domain):
        raise OSError("blocked")

    monkeypatch.setattr(whois_rdap, "raw_whois", boom)
    res = run(WhoisCollector(make_client(lambda r: httpx.Response(500)), settings)
              .collect(Target("example.com", "domain")))
    assert res.error and "RDAP" in res.error and "WHOIS" in res.error


def test_rdap_for_ip_targets(settings):
    doc = {"name": "GOOGLE", "handle": "NET-8-8-8-0-2", "country": "US", "startAddress": "8.8.8.0",
           "endAddress": "8.8.8.255", "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}], "type": "DIRECT ALLOCATION"}
    res = run(WhoisCollector(make_client(lambda r: httpx.Response(200, json=doc)), settings)
              .collect(Target("8.8.8.8", "ip", ips=["8.8.8.8"])))
    d = by_type(res, "whois")[0].data
    assert d["network_name"] == "GOOGLE" and d["cidr"] == ["8.8.8.0/24"]


# ------------------------------------------------------------------------- e-mails
def test_hunter_skipped_without_key_and_parses_with_key(settings):
    assert run(HunterCollector(make_client(lambda r: httpx.Response(500)), settings)
               .collect(Target("example.com", "domain"))).skipped
    s = replace(settings, hunter_api_key=SECRET)
    payload = {"data": {"emails": [{"value": "Jane.Doe@example.com", "confidence": 93, "type": "personal"},
                                   {"value": "info@example.com", "confidence": 99, "type": "generic"}]}}
    res = run(HunterCollector(make_client(lambda r: httpx.Response(200, json=payload)), s)
              .collect(Target("example.com", "domain")))
    got = {e.value: e.data["role_based"] for e in by_type(res, "email")}
    assert got == {"jane.doe@example.com": False, "info@example.com": True}
    err = run(HunterCollector(make_client(lambda r: httpx.Response(429)), s).collect(Target("example.com", "domain")))
    assert err.error and SECRET not in err.error


def test_security_txt_is_opt_in(settings):
    target = Target("example.com", "domain", ips=["203.0.113.5"])
    hits = []

    def handler(req):
        hits.append(str(req.url))
        return httpx.Response(200, text="Contact: mailto:Security@example.com\nContact: https://example.com/report\n")

    off = run(SecurityTxtCollector(make_client(handler), settings).collect(target))
    assert off.skipped and hits == []  # nothing is sent to the target unless explicitly enabled
    on = run(SecurityTxtCollector(make_client(handler), replace(settings, contact_target_directly=True)).collect(target))
    assert [e.value for e in by_type(on, "email")] == ["security@example.com"]
    assert hits == ["https://example.com/.well-known/security.txt"]
