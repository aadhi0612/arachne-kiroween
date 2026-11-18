"""The daily advisory feed (worker unit advisory_sync) and its runtime loading. Fake S3 + mocked HTTP: no network, no AWS."""
from __future__ import annotations

import datetime as dt
import gzip
import io
import json
import zipfile

import httpx
import pytest
from botocore.exceptions import ClientError

from remediation.sync.advisory_feed import run_feed_sync
from remediation.vulndb import feed as F
from remediation.vulndb.models import Advisory
from remediation.vulndb.store import VulnStore

BASE = "https://osv.test"
KEV = "https://kev.test/kev.json"
EPSS = "https://epss.test/epss.csv.gz"
RSS = "https://news.test/all.xml"
T0 = dt.datetime(2026, 11, 16, 2, 0, 0, tzinfo=dt.timezone.utc)


class FakeS3:
    """boto3-shaped client over a dict; `puts` is the write order, `down` makes every call fail."""
    def __init__(self):
        self.objs, self.puts, self.down, self.fail_put = {}, [], False, set()

    def _chk(self):
        if self.down:
            raise ClientError({"Error": {"Code": "ServiceUnavailable", "Message": "down"}}, "op")

    def get_object(self, Bucket, Key):
        self._chk()
        if Key not in self.objs:
            raise ClientError({"Error": {"Code": "NoSuchKey", "Message": Key}}, "GetObject")
        return {"Body": io.BytesIO(self.objs[Key])}

    def put_object(self, Bucket, Key, Body, ContentType=None):
        self._chk()
        if any(Key.endswith(s) for s in self.fail_put):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": Key}}, "PutObject")
        self.objs[Key] = bytes(Body); self.puts.append(Key)

    def copy_object(self, Bucket, Key, CopySource):
        self._chk()
        self.objs[Key] = self.objs[CopySource["Key"]]; self.puts.append(Key)


def rec(vid, pkg="requests", eco="PyPI", fixed=None, aliases=()):
    fixed = fixed or ("2.0" if eco == "PyPI" else "2.0.0")
    return {"id": vid, "aliases": list(aliases), "summary": vid, "modified": "2026-01-01T00:00:00Z",
            "affected": [{"package": {"name": pkg, "ecosystem": eco},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


def zip_of(*recs):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for r in recs:
            z.writestr(r["id"] + ".json", json.dumps(r))
    return b.getvalue()


class Upstream:
    """Mutable fake internet: per-URL (body, etag); honours If-None-Match; `broken` URLs answer 500."""
    def __init__(self):
        self.docs, self.broken, self.calls = {}, set(), []

    def set(self, url, body, etag):
        self.docs[url] = (body, etag)

    def __call__(self, req: httpx.Request):
        url = str(req.url); self.calls.append((url, req.headers.get("if-none-match")))
        if url in self.broken:
            return httpx.Response(500)
        body, etag = self.docs[url]
        if req.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        return httpx.Response(200, content=body, headers={"etag": etag})

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self))


def epss_csv(rows):
    t = "#model_version:v2025.03.14,score_date:2026-11-16T00:00:00Z\ncve,epss,percentile\n"
    t += "".join(f"{c},{s},0.5\n" for c, s in rows)
    return gzip.compress(t.encode())


@pytest.fixture
def up():
    u = Upstream()
    u.set(f"{BASE}/PyPI/all.zip", zip_of(rec("GHSA-aaaa-0001", aliases=["CVE-2026-0001"]), rec("PYSEC-2026-1"),
                                           rec("MAL-2026-1"), {**rec("GHSA-wdrw-0000"), "withdrawn": "2026-02-01T00:00:00Z"}), "py-1")
    u.set(f"{BASE}/npm/all.zip", zip_of(rec("GHSA-bbbb-0001", pkg="left-pad", eco="npm", aliases=["CVE-2026-0002"])), "npm-1")
    u.set(KEV, json.dumps({"catalogVersion": "1", "vulnerabilities": [
        {"cveID": "CVE-2026-0001", "vendorProject": "Acme Fake", "product": "Widget", "vulnerabilityName": "Widget flaw",
         "dateAdded": "2026-11-10", "knownRansomwareCampaignUse": "Unknown"}]}).encode(), "kev-1")
    u.set(RSS, RSS_BODY, "rss-1")
    u.set(EPSS, epss_csv([("CVE-2026-0001", "0.91"), ("CVE-2026-0002", "0.12"), ("CVE-2030-9999", "0.5")]), "epss-1")
    return u


RSS_BODY = (b'<?xml version="1.0"?><rss version="2.0"><channel><item><title>Fake advisory</title>'
            b'<link>https://www.cisa.gov/news-events/x</link><pubDate>Mon, 09 Nov 2026 12:00:00 +0000</pubDate></item></channel></rss>')


def sync(s3, up, **kw):
    return run_feed_sync(F.S3Objects(s3, "b"), up.client(), ecosystems=["PyPI", "npm"], osv_base=BASE, kev_url=KEV,
                         epss_url=EPSS, rss_url=RSS, **{"now": T0, **kw})


def manifest(s3):
    return json.loads(s3.objs["manifest.json"])


# ---------------------------------------------------------------- writer
def test_first_sync_writes_shards_then_the_manifest_last(up):
    s3 = FakeS3()
    out = sync(s3, up)
    assert out["ok"] and out["version"] == "20261116T020000Z"
    assert s3.puts[-1] == "manifest.json" and s3.puts.count("manifest.json") == 1
    assert set(s3.puts[:-1]) == {"versions/20261116T020000Z/osv/PyPI.jsonl.gz", "versions/20261116T020000Z/osv/npm.jsonl.gz",
                                 "versions/20261116T020000Z/kev.json.gz", "versions/20261116T020000Z/epss.json.gz",
                                 "versions/20261116T020000Z/news.json.gz"}
    m = manifest(s3)
    assert m["fetched_at"] == T0.isoformat() and m["counts"] == {"PyPI": 2, "npm": 1, "kev": 1, "epss": 3, "news": 2}
    for name, meta in m["shards"].items():
        assert F.sha256(s3.objs[meta["key"]]) == meta["sha256"] and meta["etag"]
    py = gzip.decompress(s3.objs[m["shards"]["osv:PyPI"]["key"]]).decode().splitlines()
    assert [json.loads(x)["id"] for x in py] == ["GHSA-aaaa-0001", "PYSEC-2026-1"]       # MAL- refused, sorted


def test_a_crash_before_the_manifest_leaves_the_previous_feed_visible(up):
    s3 = FakeS3(); sync(s3, up)
    before = s3.objs["manifest.json"]
    up.set(f"{BASE}/PyPI/all.zip", zip_of(rec("GHSA-aaaa-0001"), rec("PYSEC-2026-1"), rec("GHSA-new-0003")), "py-2")
    s3.fail_put = {"manifest.json"}
    with pytest.raises(ClientError):
        sync(s3, up, now=T0 + dt.timedelta(days=1))
    assert s3.objs["manifest.json"] == before                                       # readers still see the old version
    assert any(k.startswith("versions/20261117") for k in s3.objs)                  # orphaned new shards: harmless, expire


def test_unchanged_sources_are_skipped_by_etag_and_copied_forward(up):
    s3 = FakeS3(); sync(s3, up); up.calls.clear(); s3.puts.clear()
    out = sync(s3, up, now=T0 + dt.timedelta(days=1))
    assert set(out["status"].values()) == {"unchanged"} and out["ok"]
    assert dict(up.calls) == {f"{BASE}/PyPI/all.zip": "py-1", f"{BASE}/npm/all.zip": "npm-1", KEV: "kev-1", EPSS: "epss-1", RSS: "rss-1"}
    m = manifest(s3)
    assert m["fetched_at"] == (T0 + dt.timedelta(days=1)).isoformat()               # still verified current
    assert all(meta["key"].startswith("versions/20261117T020000Z/") for meta in m["shards"].values())
    assert s3.puts[-1] == "manifest.json"
    assert F.FeedReader(F.S3Objects(s3, "b")).load(m).advisories                    # the copies are readable


def test_a_failed_ecosystem_keeps_its_last_good_shard_and_the_others_still_update(up):
    s3 = FakeS3(); sync(s3, up)
    old_py = manifest(s3)["shards"]["osv:PyPI"]
    up.broken.add(f"{BASE}/PyPI/all.zip")
    up.set(f"{BASE}/npm/all.zip", zip_of(rec("GHSA-bbbb-0001", pkg="left-pad", eco="npm"), rec("GHSA-bbbb-0002", pkg="x", eco="npm")), "npm-2")
    out = sync(s3, up, now=T0 + dt.timedelta(days=1))
    m = manifest(s3)
    assert not out["ok"] and out["failed"] == ["osv:PyPI"] and not m["ok"]
    assert m["status"]["osv:PyPI"]["status"] == "failed" and "500" in m["status"]["osv:PyPI"]["error"]
    assert m["status"]["osv:npm"]["status"] == "updated" and m["counts"]["npm"] == 2
    assert m["shards"]["osv:PyPI"]["sha256"] == old_py["sha256"] and m["shards"]["osv:PyPI"]["count"] == 2   # last good, intact
    assert s3.objs[old_py["key"]] == s3.objs[m["shards"]["osv:PyPI"]["key"]]


def test_a_failed_first_ever_ecosystem_is_simply_absent(up):
    s3 = FakeS3(); up.broken.add(f"{BASE}/npm/all.zip")
    out = sync(s3, up)
    assert out["failed"] == ["osv:npm"] and "osv:npm" not in manifest(s3)["shards"]


def test_a_suspicious_shrink_or_empty_feed_is_refused(up):
    s3 = FakeS3(); sync(s3, up); good = s3.objs["manifest.json"]
    up.set(f"{BASE}/PyPI/all.zip", zip_of(rec("MAL-1")), "py-2")                    # nothing admitted
    up.set(KEV, json.dumps({"vulnerabilities": []}).encode(), "kev-2")
    out = sync(s3, up, now=T0 + dt.timedelta(days=1))
    assert set(out["failed"]) == {"osv:PyPI", "kev", "news"}
    m = manifest(s3)
    assert m["counts"]["PyPI"] == 2 and m["counts"]["kev"] == 1
    assert good != s3.objs["manifest.json"]


def test_nothing_checkable_writes_no_manifest(up):
    s3 = FakeS3(); sync(s3, up); before = s3.objs["manifest.json"]
    for u in list(up.docs): up.broken.add(u)
    with pytest.raises(RuntimeError, match="no source could be checked"):
        sync(s3, up, now=T0 + dt.timedelta(days=1))
    assert s3.objs["manifest.json"] == before


def test_running_out_of_time_keeps_last_good_for_the_rest(up):
    s3 = FakeS3(); sync(s3, up)
    left = iter([100, 100, 5, 5, 5])                               # PyPI and npm get their turn, kev and epss do not
    out = sync(s3, up, now=T0 + dt.timedelta(days=1), time_left=lambda: next(left))
    assert out["failed"] == ["epss", "kev", "news"] and out["status"]["kev"] == "skipped"
    assert set(manifest(s3)["shards"]) == {"osv:PyPI", "osv:npm", "kev", "epss", "news"}      # their last good shards carried


# ---------------------------------------------------------------- reader + store
class Clock:
    t = 0.0
    def __call__(self): return self.t


def feed_store(s3, ttl=3600, clock=None, bundled=()):
    feed = F.AdvisoryFeed(F.FeedReader(F.S3Objects(s3, "b")), ttl=ttl, **({"clock": clock} if clock else {}))
    return VulnStore(list(bundled)).attach_feed(feed), feed


def bundled(vid, fixed="1.0", pkg="requests"):
    return Advisory.from_osv(rec(vid, pkg=pkg, fixed=fixed), "golden", "CC-BY-4.0", "x", "verified")


def test_synced_advisories_are_served_and_synced_wins_by_id(up):
    s3 = FakeS3(); sync(s3, up)
    store, _ = feed_store(s3, bundled=[bundled("GHSA-aaaa-0001", fixed="1.0"), bundled("GHSA-only-bundled", pkg="flask")])
    hit = store.lookup("PyPI", "requests", "1.5")
    assert sorted(m.advisory.id for m in hit) == ["GHSA-aaaa-0001", "PYSEC-2026-1"] and hit[0].fixed_versions == ["2.0"]     # synced fix (2.0), not bundled (1.0)
    assert hit[0].advisory.source == "osv-bulk"
    assert store.lookup("PyPI", "flask", "0.1")                                              # bundled stays as fallback
    assert store.lookup("npm", "left-pad", "1.0.0")
    assert "CVE-2026-0001" in store.kev and store.epss == {"CVE-2026-0001": 0.91, "CVE-2026-0002": 0.12}   # EPSS only for our CVEs
    assert {a.id for a in store.all_advisories()} == {"GHSA-aaaa-0001", "PYSEC-2026-1", "GHSA-bbbb-0001", "GHSA-only-bundled"}


def test_without_a_feed_the_store_is_exactly_the_bundled_set():
    store = VulnStore([bundled("GHSA-x")], kev={"CVE-1"})
    assert store.feed_info() == {"enabled": False} and store.kev == {"CVE-1"} and len(store.all_advisories()) == 1


def test_ttl_rechecks_only_the_manifest_and_reloads_shards_on_a_new_version(up):
    s3 = FakeS3(); sync(s3, up); clock = Clock()
    gets = []
    real = s3.get_object
    s3.get_object = lambda Bucket, Key: (gets.append(Key), real(Bucket=Bucket, Key=Key))[1]
    store, _ = feed_store(s3, ttl=3600, clock=clock)
    assert len(store.lookup("PyPI", "requests", "1.5")) == 2
    first = len(gets)
    assert "manifest.json" in gets and first == 6
    clock.t = 1000; store.lookup("PyPI", "requests", "1.5")
    assert len(gets) == first                                                                # inside the TTL: no S3 at all
    clock.t = 3601; store.lookup("PyPI", "requests", "1.5")
    assert gets[first:] == ["manifest.json"]                                                 # same version: manifest only
    up.set(f"{BASE}/PyPI/all.zip", zip_of(rec("GHSA-aaaa-0001"), rec("GHSA-new-0009")), "py-2")
    sync(s3, up, now=T0 + dt.timedelta(days=1))
    assert "GHSA-new-0009" not in {a.id for a in store.all_advisories()}                     # inside the TTL again: not yet
    clock.t = 7300
    ids = {a.id for a in store.all_advisories()}
    assert "GHSA-new-0009" in ids and "PYSEC-2026-1" not in ids


def test_unreachable_s3_keeps_serving_the_last_loaded_data_and_retries_soon(up):
    s3 = FakeS3(); sync(s3, up); clock = Clock()
    store, feed = feed_store(s3, ttl=3600, clock=clock)
    assert store.lookup("PyPI", "requests", "1.5")
    s3.down = True; clock.t = 4000
    assert store.lookup("PyPI", "requests", "1.5") and store.lookup("npm", "left-pad", "1.0.0")   # still served
    assert "ServiceUnavailable" in feed.error
    s3.down = False; clock.t = 4000 + 61
    store.lookup("PyPI", "requests", "1.5")
    assert feed.error is None                                                                 # back after the short retry, not 1h


def test_unreachable_s3_at_startup_serves_the_bundled_set():
    s3 = FakeS3(); s3.down = True
    store, feed = feed_store(s3, bundled=[bundled("GHSA-only-bundled", pkg="flask")])
    assert [m.advisory.id for m in store.lookup("PyPI", "flask", "0.1")] == ["GHSA-only-bundled"]
    assert feed.data is None and feed.error


def test_a_corrupt_shard_never_replaces_loaded_data(up):
    s3 = FakeS3(); sync(s3, up); clock = Clock()
    store, feed = feed_store(s3, ttl=10, clock=clock)
    store.lookup("PyPI", "requests", "1.5"); v1 = feed.data.version
    sync(s3, up, now=T0 + dt.timedelta(days=1))
    s3.objs[manifest(s3)["shards"]["osv:npm"]["key"]] = b"tampered"
    clock.t = 100
    assert store.lookup("npm", "left-pad", "1.0.0") and feed.data.version == v1 and "sha256" in feed.error


def test_no_manifest_yet_means_the_bundled_set_and_no_error():
    store, feed = feed_store(FakeS3(), bundled=[bundled("GHSA-x")])
    assert len(store.all_advisories()) == 1 and feed.error is None
    assert store.feed_info()["fetched_at"] is None and store.feed_info()["enabled"]


def test_feed_info_reports_when_the_feed_was_last_updated(up):
    s3 = FakeS3(); sync(s3, up)
    store, _ = feed_store(s3)
    info = store.feed_info()                                     # manifest only: the shards are not loaded for the banner
    assert info["fetched_at"] == T0.isoformat() and info["counts"]["PyPI"] == 2 and info["loaded_version"] is None


def test_feed_from_env_needs_the_bucket():
    assert F.feed_from_env({}) is None
    f = F.feed_from_env({"ADVISORY_BUCKET": "bk", "ADVISORY_REFRESH_SECONDS": "90"}, client=FakeS3())
    assert f.ttl == 90 and f.reader.objects.bucket == "bk"
    assert F.feed_from_env({"ADVISORY_BUCKET": "bk", "ADVISORY_REFRESH_SECONDS": "x"}, client=FakeS3()).ttl == F.DEFAULT_TTL


def test_registry_mode_public_uses_public_registries_not_the_mirror_host(tmp_path):
    """Serverless has no `mirror` host: REGISTRY_MODE=public must give the Service real registries (propose_version bug)."""
    from remediation.bootstrap import build_service
    from remediation.registry import MirrorMetaClient, MultiRegistry
    base = {"REMEDIATION_STORE": "memory", "SECRET_PROVIDER": "file", "SECRETS_DIR": str(tmp_path), "PROFILE": "dev"}
    assert isinstance(build_service(base).registry, MirrorMetaClient)
    assert isinstance(build_service({**base, "REGISTRY_MODE": "public"}).registry, MultiRegistry)
