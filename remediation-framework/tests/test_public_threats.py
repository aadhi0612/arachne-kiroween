"""GET /api/public/threats: unauthenticated, allowlisted, cacheable; fake feed data only (no network)."""
from types import SimpleNamespace

from fastapi.testclient import TestClient

from remediation.api.app import create_app
from remediation.api.auth_routes import RateLimiter
from remediation.api.threats_routes import SUMMARY_MAX, build_threats, threats_router
from remediation.vulndb.feed import FeedData
from remediation.vulndb.models import Advisory, Affected
from remediation.vulndb.store import VulnStore

FIELDS = {"id", "aliases", "summary", "severity", "ecosystem", "packages", "fixed", "kev", "epss", "modified"}


def adv(i, sev="HIGH", mod="2026-01-01T00:00:00Z", eco="npm", names=("pkg",), fixed="1.2.3", summary="s", cve=None):
    rng = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])}]
    return Advisory(i, [cve] if cve else [], summary, [Affected(eco, n, rng) for n in names], sev, "osv-bulk", "CC0-1.0",
                    "t", "synced", "secret details", mod, ["https://x"])


class FakeFeed:
    def __init__(self, data): self.data, self.ttl = data, 1

    def due(self): return False

    def refresh(self): return False


def store(advs, kev=(), epss=None, feed=True):
    s = VulnStore([], set(), {})
    if feed:
        s.attach_feed(FakeFeed(FeedData("v1", "2026-11-18T03:00:00Z", advs, set(kev), epss or {})))
        s._apply(s._remote.data)
    else:
        for a in advs: s.add(a)
        s.kev, s.epss = set(kev), epss or {}
    return s


def client(vulns):
    app = create_app(SimpleNamespace(vulns=vulns), object(), "https://t.test/mcp", None)
    return TestClient(app, base_url="https://t.test")


def test_no_auth_needed_and_cache_header():
    r = client(store([adv("GHSA-1")])).get("/api/public/threats")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "public, max-age=300"


def test_field_allowlist_counts_and_source():
    s = store([adv("GHSA-a", cve="CVE-2026-1", names=("a", "b", "c", "d")), adv("GHSA-b", sev="LOW", eco="PyPI")],
              kev={"CVE-2026-1"}, epss={"CVE-2026-1": 0.9})
    d = client(s).get("/api/public/threats").json()
    assert set(d) == {"source", "fetched_at", "news", "counts", "latest"}
    assert d["source"] == "feed" and d["fetched_at"] == "2026-11-18T03:00:00Z"
    assert d["counts"] == {"total": 2, "known_exploited": 1, "epss_high": 1, "epss_threshold": 0.5,
                           "ecosystems": {"PyPI": 1, "npm": 1}}
    assert len(d["latest"]) == 1                       # LOW is not listed
    x = d["latest"][0]
    assert set(x) == FIELDS
    assert x["packages"] == ["a", "b", "c"] and x["kev"] is True and x["epss"] == 0.9 and x["fixed"] == "1.2.3"
    assert x["aliases"] == ["CVE-2026-1"] and x["modified"] == "2026-01-01"
    assert "secret details" not in str(d) and "https://x" not in str(d)


def test_kev_first_then_newest_and_limit_12():
    advs = [adv(f"GHSA-{i:02}", mod=f"2026-02-{i + 1:02}T00:00:00Z") for i in range(20)]
    advs.append(adv("GHSA-old-kev", mod="2020-01-01T00:00:00Z", cve="CVE-2020-1", sev="CRITICAL"))
    latest = build_threats(store(advs, kev={"CVE-2020-1"}))["latest"]
    assert len(latest) == 12
    assert latest[0]["id"] == "GHSA-old-kev" and latest[0]["kev"]
    assert [a["id"] for a in latest[1:4]] == ["GHSA-19", "GHSA-18", "GHSA-17"]


def test_summary_is_truncated_and_plain():
    long = "x" * 500
    d = build_threats(store([adv("GHSA-1", summary="line\x00one\n\n  two " + long)]))
    s = d["latest"][0]["summary"]
    assert len(s) <= SUMMARY_MAX and s.endswith("…") and "\x00" not in s and "\n" not in s


def test_no_fixed_version_is_null():
    assert build_threats(store([adv("GHSA-1", fixed=None)]))["latest"][0]["fixed"] is None


def test_bundled_when_feed_not_loaded():
    d = client(store([adv("GHSA-1")], feed=False)).get("/api/public/threats").json()
    assert d["source"] == "bundled" and d["fetched_at"] is None and d["counts"]["total"] == 1


def test_unconfigured_service_answers_empty_bundled():
    r = TestClient(create_app(None, object(), "https://t.test/mcp", None), base_url="https://t.test").get("/api/public/threats")
    assert r.status_code == 200 and r.json()["source"] == "bundled"
    assert r.json()["counts"]["total"] == 0 and r.json()["latest"] == []


def test_failure_is_503_never_cached():
    def boom(): raise RuntimeError("x")
    from fastapi import FastAPI
    app = FastAPI(); app.include_router(threats_router(boom))
    r = TestClient(app).get("/api/public/threats")
    assert r.status_code == 503 and r.headers["cache-control"] == "no-store"


def test_landing_threat_section_is_safe_and_sourced():
    import json
    import re
    from remediation.api import web_assets as WA
    html = (WA.WEB / "public" / "index.html").read_text()
    assert 'id="threats"' in html and 'href="#threats"' in html
    assert html.index('id="how"') < html.index('id="threats"') < html.index('id="pricing"')
    assert "innerHTML" not in html and "/api/public/threats" in html
    assert "Sources are linked; Arachne is not affiliated with any company named." in html
    data = json.loads(re.search(r'id="th-news-data">(.*?)</script>', html, re.S).group(1))
    assert data["verified_on"] and 5 <= len(data["items"]) <= 6
    for it in data["items"]:
        assert it["sources"] and all(s["url"].startswith("https://") for s in it["sources"])
        assert it["reported"].startswith(("Reported by", "Alleged by"))


def test_rate_limited_per_ip():
    from fastapi import FastAPI
    app = FastAPI(); app.include_router(threats_router(lambda: None, RateLimiter(rate=2, per=60.0)))
    c = TestClient(app)
    codes = [c.get("/api/public/threats").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
