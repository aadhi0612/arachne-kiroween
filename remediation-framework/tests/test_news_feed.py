"""CISA news (KEV additions + advisories RSS): parsing, allowlists, hostile XML, isolation in the sync, the API shape.
Fake HTTP + fake S3 only: no network, no AWS."""
from __future__ import annotations

import datetime as dt
import gzip
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from remediation.api.app import create_app
from remediation.sync import news_feed as N
from remediation.vulndb.store import VulnStore

from test_advisory_feed import EPSS, KEV, RSS, FakeS3, feed_store, manifest, sync, up  # noqa: F401  (up is a fixture)

NOW = dt.datetime(2026, 11, 18, 3, 0, tzinfo=dt.timezone.utc)


def kev_doc(rows):
    return {"catalogVersion": "x", "vulnerabilities": rows}


def krow(i, vendor="Fakeco", added="2026-11-10", **kw):
    return {"cveID": f"CVE-2026-{1000 + i}", "vendorProject": vendor, "product": f"P{i}", "vulnerabilityName": f"Flaw {i}",
            "dateAdded": added, "shortDescription": "SECRET DESCRIPTION", "requiredAction": "x", "dueDate": "2026-12-01",
            "knownRansomwareCampaignUse": "Unknown", **kw}


def rss(*items):
    body = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate></item>" for t, l, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{body}</channel></rss>'.encode()


GOOD = ("Fake advisory", "https://www.cisa.gov/news-events/ics-advisories/icsa-26-001-01", "Tue, 17 Nov 2026 12:00:00 +0000")


# ---------------------------------------------------------------- KEV
def test_kev_window_ordering_ransomware_due_date_and_no_description():
    rows = [krow(1, added="2026-11-17", knownRansomwareCampaignUse="Known"), krow(2, added="2026-11-17"),
            krow(3, added="2026-09-20"), krow(4, added="2026-09-18"),            # 59 days (in) and 61 days (out)
            krow(5, added="2026-11-30"), {**krow(6), "cveID": "not-a-cve"}, {**krow(7), "dateAdded": "2026-13-45"}, "junk"]
    recent, _ = N.parse_kev(kev_doc(rows), NOW)
    assert [r["cveID"] for r in recent] == ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]   # newest first, id tiebreak
    assert recent[0]["ransomware"] is True and recent[1]["ransomware"] is False
    assert recent[0]["due_date"] == "2026-12-01"
    assert set(recent[0]) == {"cveID", "vendor", "product", "name", "date_added", "ransomware", "due_date"}
    assert "SECRET" not in json.dumps(recent)


def test_kev_recent_is_capped_at_40_and_vendor_counts_use_the_30_day_window():
    rows = [krow(i, vendor="Big", added="2026-11-17") for i in range(50)]
    rows += [krow(100 + i, vendor="Mid", added="2026-11-01") for i in range(3)]
    rows += [krow(200 + i, vendor="Old", added="2026-10-01") for i in range(9)]            # 48 days: recent yes, vendors no
    recent, vendors = N.parse_kev(kev_doc(rows), NOW)
    assert len(recent) == 40
    assert vendors == [{"vendor": "Big", "count": 50}, {"vendor": "Mid", "count": 3}]


def test_vendor_list_is_top_12_with_stable_ties():
    rows = [krow(i, vendor=f"V{i:02d}", added="2026-11-17") for i in range(15)]
    _, vendors = N.parse_kev(kev_doc(rows), NOW)
    assert len(vendors) == 12 and [v["vendor"] for v in vendors][:3] == ["V00", "V01", "V02"]


def test_field_caps_and_control_characters():
    r = krow(1, vendor="A" * 500, product="B\x00\x1b[31m" + "C" * 500, vulnerabilityName="N\n" * 200)
    recent, vendors = N.parse_kev(kev_doc([r]), NOW)
    row = recent[0]
    assert len(row["vendor"]) <= 120 and len(row["product"]) <= 120 and len(row["name"]) <= 120
    assert "\x00" not in row["product"] and "\x1b" not in row["product"] and "\n" not in row["name"]
    assert len(vendors[0]["vendor"]) <= 120


# ---------------------------------------------------------------- RSS
def test_rss_parse_sorts_caps_and_drops_non_cisa_links():
    items = [(f"T{i}", f"https://www.cisa.gov/a/{i}", f"Mon, {i + 1:02d} Nov 2026 10:00:00 +0000") for i in range(25)]
    bad = [("evil", "https://evil.example/x", GOOD[2]), ("http", "http://www.cisa.gov/x", GOOD[2]),
           ("userinfo", "https://www.cisa.gov@evil.example/x", GOOD[2]), ("sub", "https://www.cisa.gov.evil.example/x", GOOD[2]),
           ("js", "javascript:alert(1)", GOOD[2]), ("port", "https://www.cisa.gov:8443/x", GOOD[2]),
           ("nodate", "https://www.cisa.gov/y", "not a date")]
    out = N.parse_rss(rss(*items, *bad))
    assert len(out) == 20 and out[0]["title"] == "T24" and out[0]["published"] == "2026-11-25"
    assert all(o["link"].startswith("https://www.cisa.gov/") for o in out)
    assert not {"evil", "http", "userinfo", "sub", "js", "port", "nodate"} & {o["title"] for o in out}
    assert set(out[0]) == {"title", "link", "published"}


@pytest.mark.parametrize("payload", [
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "boom">]><rss><channel><item><title>&x;</title></item></channel></rss>',
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><rss>&b;</rss>',
    b'<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://127.0.0.1/evil.dtd"><rss/>',
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss><x>&x;</x></rss>',
])
def test_hostile_xml_is_refused(payload):
    with pytest.raises(ValueError):
        N.parse_rss(payload)


def test_huge_and_malformed_xml_are_refused():
    with pytest.raises(ValueError):
        N.parse_rss(b"<rss>" + b"a" * (N.MAX_RSS_BYTES + 1))
    with pytest.raises(Exception):
        N.parse_rss(b"<rss><channel><item>")


def test_sanitize_drops_unknown_fields_and_bad_links():
    one = N.parse_kev(kev_doc([krow(1, added="2026-11-17")]), NOW)[0][0]
    doc = {"fetched_at": "t", "secret": 1, "kev_recent": [{**one, "shortDescription": "x"}],
           "kev_vendors_30d": [{"vendor": "V", "count": 2, "x": 1}, {"vendor": "", "count": 1}, {"vendor": "B", "count": True}],
           "advisories": [{"title": "ok", "link": "https://www.cisa.gov/a", "published": "2026-11-01", "html": "<b>"},
                          {"title": "bad", "link": "https://evil.example/", "published": "2026-11-01"}]}
    d = N.sanitize(doc)
    assert set(d) == {"fetched_at", "kev_recent", "kev_vendors_30d", "advisories"}
    assert "shortDescription" not in d["kev_recent"][0] and d["kev_vendors_30d"] == [{"vendor": "V", "count": 2}]
    assert d["advisories"] == [{"title": "ok", "link": "https://www.cisa.gov/a", "published": "2026-11-01"}]
    assert N.sanitize("x") is None and N.page_view({"kev_recent": [], "advisories": []}) is None


def test_page_view_caps():
    kev = [N.parse_kev(kev_doc([krow(i, added="2026-11-17")]), NOW)[0][0] for i in range(30)]
    advs = [{"title": f"t{i}", "link": f"https://www.cisa.gov/{i}", "published": "2026-11-01"} for i in range(20)]
    v = N.page_view({"fetched_at": "t", "kev_recent": kev, "kev_vendors_30d": [{"vendor": f"v{i}", "count": 1} for i in range(12)],
                     "advisories": advs})
    assert (len(v["kev_recent"]), len(v["vendors"]), len(v["advisories"])) == (12, 12, 8)
    assert set(v) == {"fetched_at", "kev_recent", "vendors", "advisories"}


# ---------------------------------------------------------------- sync integration
def news_doc(s3):
    return json.loads(gzip.decompress(s3.objs[manifest(s3)["shards"]["news"]["key"]]))


def test_news_is_published_in_the_shard_with_status_and_manifest_last(up):
    up.set(KEV, json.dumps(kev_doc([krow(1, added="2026-11-14", knownRansomwareCampaignUse="Known")])).encode(), "kev-1")
    up.set(RSS, rss(GOOD), "rss-1")
    s3 = FakeS3(); out = sync(s3, up)
    assert out["ok"] and s3.puts[-1] == "manifest.json" and out["status"]["news"] == "updated"
    d = news_doc(s3)
    assert d["fetched_at"] and d["kev_recent"][0]["ransomware"] is True and d["advisories"][0]["title"] == "Fake advisory"
    assert manifest(s3)["status"]["news"]["stats"] == {"kev": "updated", "rss": "updated"}


def test_news_failure_never_blocks_other_shards_and_keeps_last_good_news(up):
    s3 = FakeS3(); sync(s3, up); good = news_doc(s3)
    up.broken.add(RSS)
    up.set(KEV, json.dumps(kev_doc([])).encode(), "kev-2")                                  # RSS 500 and KEV unusable
    up.set("https://osv.test/npm/all.zip", up.docs["https://osv.test/npm/all.zip"][0], "npm-2")
    out = sync(s3, up, now=NOW + dt.timedelta(hours=6))
    m = manifest(s3)
    assert "news" in out["failed"] and m["status"]["news"]["status"] == "failed"
    assert news_doc(s3) == good                                                              # carried forward
    assert m["status"]["osv:npm"]["status"] == "updated"                                    # others unaffected


def test_other_failures_do_not_block_news(up):
    s3 = FakeS3()
    for u in ("https://osv.test/PyPI/all.zip", "https://osv.test/npm/all.zip", EPSS):
        up.broken.add(u)
    out = sync(s3, up)
    assert out["status"]["news"] == "updated" and "news" in manifest(s3)["shards"]


def test_one_upstream_down_keeps_that_part_from_the_previous_shard(up):
    up.set(KEV, json.dumps(kev_doc([krow(1, added="2026-11-14")])).encode(), "kev-1")
    s3 = FakeS3(); sync(s3, up)
    up.broken.add(RSS)
    up.set(KEV, json.dumps(kev_doc([krow(1, added="2026-11-14"), krow(2, added="2026-11-15")])).encode(), "kev-2")
    out = sync(s3, up, now=NOW)
    d = news_doc(s3)
    assert out["status"]["news"] == "updated" and len(d["kev_recent"]) == 2 and len(d["advisories"]) == 1     # rss part kept
    assert manifest(s3)["status"]["news"]["stats"]["rss"] == "failed"


def test_news_etag_skip_sends_if_none_match_for_both_upstreams(up):
    s3 = FakeS3(); sync(s3, up); up.calls.clear()
    out = sync(s3, up, now=NOW)
    assert out["status"]["news"] == "unchanged"
    assert (RSS, "rss-1") in up.calls and (KEV, "kev-1") in up.calls


def test_hostile_rss_fails_only_the_rss_part(up):
    s3 = FakeS3(); sync(s3, up)
    up.set(RSS, b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><rss/>', "rss-2")
    up.set(KEV, json.dumps(kev_doc([krow(9, added="2026-11-16")])).encode(), "kev-2")
    out = sync(s3, up, now=NOW)
    assert out["status"]["news"] == "updated" and news_doc(s3)["advisories"][0]["title"] == "Fake advisory"


# ---------------------------------------------------------------- reader + endpoint
def client(vulns):
    return TestClient(create_app(SimpleNamespace(vulns=vulns), object(), "https://t.test/mcp", None), base_url="https://t.test")


def test_endpoint_news_shape_from_the_synced_feed(up):
    up.set(KEV, json.dumps(kev_doc([krow(i, vendor=f"V{i}", added="2026-11-14") for i in range(20)])).encode(), "kev-1")
    up.set(RSS, rss(GOOD), "rss-1")
    s3 = FakeS3(); sync(s3, up)
    store, _ = feed_store(s3)
    n = client(store).get("/api/public/threats").json()["news"]
    assert set(n) == {"fetched_at", "kev_recent", "vendors", "advisories"}
    assert len(n["kev_recent"]) == 12 and len(n["vendors"]) == 12 and n["advisories"][0]["link"].startswith("https://www.cisa.gov/")
    assert set(n["kev_recent"][0]) == {"cveID", "vendor", "product", "name", "date_added", "ransomware", "due_date"}


def test_endpoint_news_is_null_without_feed_or_news(up):
    assert client(VulnStore([], set(), {})).get("/api/public/threats").json()["news"] is None
    s3 = FakeS3(); sync(s3, up)
    m = manifest(s3); del m["shards"]["news"]; s3.objs["manifest.json"] = json.dumps(m).encode()      # an older manifest without news
    store, _ = feed_store(s3)
    r = client(store).get("/api/public/threats")
    assert r.status_code == 200 and r.json()["news"] is None and r.headers["cache-control"] == "public, max-age=300"


def test_a_corrupt_news_shard_costs_only_the_news(up):
    s3 = FakeS3(); sync(s3, up)
    s3.objs[manifest(s3)["shards"]["news"]["key"]] = b"garbage"
    store, feed = feed_store(s3)
    assert store.lookup("PyPI", "requests", "1.5") and store.news() is None and feed.error is None
