"""AdvisoryRepo on the ItemStore (Task 37): per-package items, head, aliases, the `FEED#<day>#<shard>` change feed and
its cursor, KEV/EPSS joins, explanations, the `DEP#` fan-out read, the item-backed sync state, the sync writer and the
VulnStore provider. Runs on the in-memory engine and DynamoDB Local. Postgres has no advisory table (legacy reads the
file VulnStore), so the advisories port stays Unsupported there."""
import datetime as dt
import json
import uuid

import pytest

from conftest import KB, FX
from remediation.store import keys
from remediation.store.blobs import MemoryBlobStore
from remediation.store.errors import ScopeViolation
from remediation.store.item import ItemBackedStore
from remediation.store.item.advisories import (ItemSyncState, RateLimitedWrites, decode_cursor, encode_cursor,
                                               feed_shard)
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope
from remediation.sync.item_sink import AdvisorySink
from remediation.vulndb.dynamo_provider import DynamoAdvisoryProvider
from remediation.vulndb.models import Advisory, Affected
from remediation.vulndb.store import VulnStore

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 11, 13, 12, 0, tzinfo=UTC)
SALT = b"test-salt"
SYS = SystemScope("advisory-sync")
NON_SYSTEM = [TenantScope("t1"), TenantScope("t1", "a1"), PersonScope("a1"), PreAuthScope()]


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def env(item_backend):
    """(store, clock, blobs) over a fresh, empty ItemStore: the feed and aliases are global partitions."""
    clock, blobs = Clock(), MemoryBlobStore()
    return ItemBackedStore(item_backend(), SALT, clock=clock, blobs=blobs), clock, blobs


def _adv(i, eco="PyPI", name=None, aliases=(), modified="2026-11-01T00:00:00Z", severity="HIGH", fixed="2.0.0",
         versions=()):
    name = name or f"pkg-{i}"
    return Advisory(f"GHSA-test-{i:04d}", list(aliases), f"summary {i}",
                    [Affected(eco, name, [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
                              list(versions))],
                    severity, "fixture", "fixture", "test", "unverified", f"details {i}", modified, [])


def _proj(m):
    return (m.advisory.id, m.package, m.ecosystem, m.installed, tuple(m.fixed_versions), m.fix_state.value,
            m.advisory.summary, m.advisory.severity, tuple(m.advisory.aliases))


# 1. lookup parity ----------------------------------------------------------------------------------------------------
def _probe_versions(store: VulnStore):
    """Every package/version in fixtures/packages/registry.json, plus every range boundary and listed version of every
    advisory in the fixture KB (so in-range, boundary and out-of-range versions are all exercised)."""
    probes = set()
    for key, vers in json.loads((FX / "packages" / "registry.json").read_text()).items():
        eco, name = key.split("/", 1)
        probes |= {({"pypi": "PyPI", "npm": "npm"}[eco], name, v) for v in vers}
    for a in store.all_advisories():
        for af in a.affected:
            vs = set(af.versions) | {ev[k] for r in af.ranges for ev in r["events"] for k in ev if ev[k] != "0"}
            probes |= {(af.ecosystem, af.name, v) for v in vs}
    return sorted(probes)


def test_lookup_matches_vulnstore_on_fixture_kb(env):
    store, _, _ = env
    local = VulnStore.load(KB)
    repo = store.bind(SYS).advisories
    for a in local.all_advisories():
        repo.put(a, NOW, None)
    remote = VulnStore([], providers=[DynamoAdvisoryProvider(store.bind(TenantScope("t1")).advisories)])
    probes, hits = _probe_versions(local), 0
    assert probes
    for eco, name, ver in probes:
        want = sorted(_proj(m) for m in local.lookup(eco, name, ver))
        got = sorted(_proj(m) for m in remote.lookup(eco, name, ver))
        assert got == want, (eco, name, ver)
        hits += len(got)
    assert hits > 0  # not vacuous: the provider really answered


def test_authoritative_provider_failure_is_not_silently_empty(env):
    store, _, _ = env

    class Broken:
        def by_package(self, eco, name):
            raise RuntimeError("table unreachable")

    with pytest.raises(RuntimeError):
        VulnStore([], providers=[DynamoAdvisoryProvider(Broken())]).lookup("PyPI", "x", "1.0")


# 2. aliases ----------------------------------------------------------------------------------------------------------
def test_alias_resolves(env):
    store, _, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(1, aliases=["CVE-2026-0001", "PYSEC-2026-1"], name="a-pkg"), NOW, None)
    a2 = _adv(2, aliases=["CVE-2026-0002"])
    a2.affected.append(Affected("npm", "left-pad", [{"type": "SEMVER", "events": [{"introduced": "0"}]}], []))
    w.put(a2, NOW, None)
    r = store.bind(TenantScope("t1")).advisories
    for q in ("CVE-2026-0001", "cve-2026-0001", "PYSEC-2026-1", "GHSA-test-0001", "ghsa-TEST-0001"):
        assert r.get(q).id == "GHSA-test-0001", q
    full = r.get("CVE-2026-0002")
    assert full.id == "GHSA-test-0002" and full.details == "details 2"
    assert {(af.ecosystem, af.name) for af in full.affected} == {("PyPI", "pkg-2"), ("npm", "left-pad")}
    assert r.get("CVE-2099-9999") is None and r.get("") is None
    assert [a.id for a in r.by_package("npm", "LEFT-PAD")] == ["GHSA-test-0002"]


def test_shared_alias_resolves_deterministically(env):
    store, _, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(7, aliases=["CVE-2026-7777"]), NOW, None)
    w.put(_adv(3, aliases=["CVE-2026-7777"]), NOW, None)
    assert store.bind(PersonScope("a1")).advisories.get("CVE-2026-7777").id == "GHSA-test-0003"  # lowest id wins


def test_reput_moves_packages_and_aliases_and_withdraw_deletes(env):
    store, _, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(1, name="old-pkg", aliases=["CVE-2026-1111"], modified="2026-11-01T00:00:00Z"), NOW, None)
    assert w.put(_adv(1, name="old-pkg", aliases=["CVE-2026-1111"], modified="2026-11-01T00:00:00Z"), NOW, None) is False
    assert w.put(_adv(1, name="new-pkg", aliases=["CVE-2026-2222"], modified="2026-11-02T00:00:00Z"), NOW, None) is True
    assert w.by_package("PyPI", "old-pkg") == [] and w.get("CVE-2026-1111") is None
    assert [a.id for a in w.by_package("PyPI", "new-pkg")] == ["GHSA-test-0001"]
    assert w.put(_adv(1, name="older", modified="2026-10-01T00:00:00Z"), NOW, None) is False  # older never wins
    w.delete("GHSA-test-0001")
    assert w.get("GHSA-test-0001") is None and w.get("CVE-2026-2222") is None and w.by_package("PyPI", "new-pkg") == []
    items, _ = w.feed(encode_cursor({"day": "2026-11-01", "last": {}}), 100)
    assert items == []


# 3. feed -------------------------------------------------------------------------------------------------------------
def test_feed_cursor_pages_without_gaps_or_dupes(env):
    store, clock, _ = env
    w = store.bind(SYS).advisories
    days = [dt.datetime(2026, 11, d, tzinfo=UTC) for d in (10, 11, 12)]
    put = {}
    for i in range(300):
        ts = days[i % 3] + dt.timedelta(minutes=i)
        w.put(_adv(i, modified=ts.isoformat()), ts, None)
        put[f"GHSA-test-{i:04d}"] = ts
    assert {feed_shard(i) for i in put} == set(range(8))
    clock.now = dt.datetime(2026, 11, 13, 1, tzinfo=UTC)
    r = store.bind(TenantScope("t1")).advisories
    cursor, seen, pages = encode_cursor({"day": "2026-11-10", "last": {}}), [], 0
    while True:
        items, cursor = r.feed(cursor, 50)
        assert len(items) <= 50
        seen += [x["id"] for x in items]
        pages += 1
        if not items:
            break
        if pages == 3:  # a new advisory lands mid-walk (today): it must still be delivered, once
            w.put(_adv(999), clock.now, None)
            put["GHSA-test-0999"] = clock.now
    assert len(seen) == len(set(seen)) == 301 and set(seen) == set(put)
    assert seen == sorted(seen, key=lambda i: put[i])  # oldest first
    assert pages == 8  # 6 full pages, one of 1, then the empty one
    w.put(_adv(1000), clock.now + dt.timedelta(seconds=1), None)
    items, cursor2 = r.feed(cursor, 50)
    assert [x["id"] for x in items] == ["GHSA-test-1000"] and r.feed(cursor2, 50)[0] == []


def test_feed_without_cursor_is_newest_page_then_only_newer(env):
    store, clock, _ = env
    w = store.bind(SYS).advisories
    for i in range(30):
        ts = NOW - dt.timedelta(days=2, hours=i)
        w.put(_adv(i, severity="CRITICAL" if i % 3 == 0 else "LOW"), ts, None)
    r = store.bind(PersonScope("a1")).advisories
    items, cur = r.feed(None, 5)
    assert [x["id"] for x in items] == [f"GHSA-test-{i:04d}" for i in (4, 3, 2, 1, 0)]  # newest five, oldest first
    assert set(items[0]) >= {"id", "aliases", "summary", "severity", "ecosystems", "packages", "modified", "kev", "epss"}
    assert r.feed(cur, 50)[0] == []
    crit, _ = r.feed(None, 3, severity_min="CRITICAL")
    assert [x["id"] for x in crit] == ["GHSA-test-0006", "GHSA-test-0003", "GHSA-test-0000"]
    assert r.feed(None, 5, ecosystem="npm")[0] == []
    w.put(_adv(50, eco="npm"), NOW, None)
    assert [x["id"] for x in r.feed(cur, 50, ecosystem="npm")[0]] == ["GHSA-test-0050"]


def test_feed_never_passes_an_open_day(env):
    """Today's day stays the cursor's day until it closes, so a write later today is not skipped."""
    store, clock, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(1), NOW, None)
    r = store.bind(TenantScope("t1")).advisories
    items, cur = r.feed(None, 10)
    assert decode_cursor(cur)["day"] == "2026-11-13"
    w.put(_adv(2), NOW + dt.timedelta(hours=1), None)
    assert [x["id"] for x in r.feed(cur, 10)[0]] == ["GHSA-test-0002"]


@pytest.mark.parametrize("bad", ["", "!!", encode_cursor({"day": "2026-13-45", "last": {}}),
                                 encode_cursor({"day": "2026-11-01", "last": {"8": "x"}}),
                                 encode_cursor({"day": "2026-11-01", "last": {"0": 5}}),
                                 encode_cursor({"day": "2026-11-01", "last": {}, "extra": 1}),
                                 encode_cursor({"day": "2026-11-01"})])
def test_feed_rejects_malformed_cursor(env, bad):
    store, _, _ = env
    with pytest.raises(ValueError):
        store.bind(TenantScope("t1")).advisories.feed(bad, 10)


def test_feed_limit_bounds(env):
    store, _, _ = env
    for lim in (0, 101, True, "5"):
        with pytest.raises(ValueError):
            store.bind(TenantScope("t1")).advisories.feed(None, lim)


# 4. bulk import day --------------------------------------------------------------------------------------------------
def _osv(i, modified, name=None, withdrawn=False):
    r = {"id": f"GHSA-blk{i:01d}-aaaa-bbbb", "modified": modified, "summary": f"s{i}", "aliases": [f"CVE-2021-{i:04d}"],
         "affected": [{"package": {"ecosystem": "PyPI", "name": name or f"bulk-{i}"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}]}],
         "_sync": {"source": "osv-bulk", "license": "CC-BY-4.0", "attribution": "GitHub"}}
    if withdrawn:
        r["withdrawn"] = modified
    return r


def test_bulk_import_uses_modified_day(env):
    store, clock, _ = env
    sink = AdvisorySink(store.bind(SYS).advisories, clock=clock)
    st = sink("osv-bulk", [_osv(1, "2021-03-04T05:06:07Z")], set(), bulk=True)
    st2 = sink("osv-bulk", [_osv(2, "2021-03-04T05:06:07Z")], set(), bulk=False)
    assert st["written"] == 1 and st2["written"] == 1
    h1 = store.items.get(keys.advisory_head_key("GHSA-BLK1-AAAA-BBBB"))
    h2 = store.items.get(keys.advisory_head_key("GHSA-BLK2-AAAA-BBBB"))
    assert h1["GSI1PK"].startswith("FEED#2021-03-04#") and h1["GSI1SK"].startswith("2021-03-04T05:06:07")
    assert h2["GSI1PK"].startswith("FEED#2026-11-13#")
    assert sink("osv-bulk", [_osv(1, "2021-03-04T05:06:07Z")], set(), bulk=False)["unchanged"] == 1  # rerun: no-op
    assert sink("osv-bulk", [], {"GHSA-blk1-aaaa-bbbb"}, bulk=False)["deleted"] == 1
    assert store.bind(SYS).advisories.get("CVE-2021-0001") is None


def test_sink_skips_bad_records_and_unlicensed(env):
    store, clock, _ = env
    sink = AdvisorySink(store.bind(SYS).advisories, clock=clock)
    bad = _osv(3, "2021-01-01T00:00:00Z", name="bad#name")
    nolic = {**_osv(4, "2021-01-01T00:00:00Z"), "_sync": {"source": "osv-bulk", "license": "CC-BY-NC-4.0",
                                                         "attribution": "x"}}
    st = sink("osv-bulk", [bad, nolic, _osv(5, "2021-01-01T00:00:00Z")], set(), bulk=True)
    assert st == {"written": 1, "unchanged": 0, "skipped": 2, "deleted": 0}


def test_osv_bulk_sync_writes_items_before_mark(env, tmp_path):
    import httpx
    from remediation.sync import osv_bulk
    from remediation.sync.state import SyncState
    store, clock, _ = env
    rec = {k: v for k, v in _osv(6, "2025-05-05T00:00:00Z").items() if k != "_sync"}

    def handler(req):
        if req.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text=f"2025-05-05T00:00:00Z,{rec['id']}\n")
        return httpx.Response(200, json=rec)

    http = httpx.Client(transport=httpx.MockTransport(handler))
    st = SyncState(tmp_path / "s.json")
    st.set("osv-bulk", "PyPI", "hwm", "2000-01-01T00:00:00Z")  # incremental run (per-record fetch)

    def failing(*a, **kw):
        raise RuntimeError("throttled")

    with pytest.raises(RuntimeError):
        osv_bulk.sync_ecosystem(http, "PyPI", tmp_path, st, sink=failing)
    assert st.get("osv-bulk", "PyPI", "hwm") == "2000-01-01T00:00:00Z"  # mark not advanced past unwritten items
    stats = osv_bulk.sync_ecosystem(http, "PyPI", tmp_path, st, sink=AdvisorySink(store.bind(SYS).advisories,
                                                                                    clock=clock))
    assert stats["items"] == {"written": 1, "unchanged": 0, "skipped": 0, "deleted": 0}
    assert st.get("osv-bulk", "PyPI", "hwm") == "2025-05-05T00:00:00Z"
    assert store.bind(TenantScope("t1")).advisories.get("CVE-2021-0006").id == rec["id"]


def test_item_sync_state_persists_marks(env):
    store, clock, _ = env
    s = store.bind(SYS).advisories.sync_state()
    assert isinstance(s, ItemSyncState) and s.get("osv-bulk", "PyPI", "hwm") is None
    s.set("osv-bulk", "PyPI", "hwm", "2026-01-01T00:00:00Z")
    s.mark_ok("osv:PyPI", NOW)
    again = store.bind(SYS).advisories.sync_state()
    assert again.get("osv-bulk", "PyPI", "hwm") == "2026-01-01T00:00:00Z"
    assert again.get("osv:PyPI", "last_success") == NOW.isoformat()


# 5. oversize ---------------------------------------------------------------------------------------------------------
def test_oversize_raw_goes_to_blob(env):
    store, _, blobs = env
    w = store.bind(SYS).advisories
    small = _adv(1)
    w.put(small, NOW, b'{"id":"GHSA-test-0001"}')
    assert "raw_ref" not in store.items.get(keys.advisory_head_key("GHSA-TEST-0001"))
    big = _adv(2, name="huge", versions=[f"0.0.{i}" for i in range(40_000)], fixed="0.0.0")  # range matches nothing: only the list
    raw = json.dumps({"id": big.id, "pad": "x" * 300_001}).encode()
    w.put(big, NOW, raw)
    head = store.items.get(keys.advisory_head_key("GHSA-TEST-0002"))
    assert blobs.get(head["raw_ref"], tenant_id=None) == raw
    pkg = store.items.get(keys.advisory_package_key("PyPI", "huge", "GHSA-TEST-0002"))
    assert "affected_ref" in pkg and len(json.dumps(pkg)) < 300_000  # the item stays under the 400 KB cap
    remote = VulnStore([], providers=[DynamoAdvisoryProvider(store.bind(TenantScope("t1")).advisories)])
    assert [m.advisory.id for m in remote.lookup("PyPI", "huge", "0.0.39999")] == ["GHSA-test-0002"]
    assert remote.lookup("PyPI", "huge", "9.9.9") == []
    assert len(store.bind(TenantScope("t1")).advisories.get("GHSA-test-0002").affected[0].versions) == 40_000


# 6. enrichment, explanations, fan-out -------------------------------------------------------------------------------
def test_enrichment_joins_on_read_and_does_not_move_feed(env):
    store, _, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(1, aliases=["CVE-2026-0001"]), NOW - dt.timedelta(days=1), None)
    sk_before = store.items.get(keys.advisory_head_key("GHSA-TEST-0001"))["GSI1SK"]
    w.set_enrichment("CVE-2026-0001", True, 0.42)
    assert store.items.get(keys.advisory_head_key("GHSA-TEST-0001"))["GSI1SK"] == sk_before
    items, _ = store.bind(TenantScope("t1")).advisories.feed(None, 10)
    assert items[0]["kev"] is True and items[0]["epss"] == pytest.approx(0.42)
    w.put(_adv(1, aliases=["CVE-2026-0001"], modified="2026-11-05T00:00:00Z"), NOW, None)  # re-put keeps the join
    items, _ = store.bind(TenantScope("t1")).advisories.feed(None, 10)
    assert items[0]["kev"] is True


def test_explanations_round_trip(env):
    store, _, _ = env
    store.bind(SYS).advisories.put_explanation("GHSA-test-0001#claude-x", {"impact": "rce", "n": 1.5})
    r = store.bind(TenantScope("t1")).advisories
    assert r.get_explanation("GHSA-test-0001#claude-x") == {"impact": "rce", "n": 1.5}
    assert r.get_explanation("GHSA-test-0001#other") is None
    for bad in ("nomodel", "#m", "a#", "a#b#c"):
        with pytest.raises(ValueError):
            r.get_explanation(bad)


def test_affected_tenants_system_only(env):
    store, _, _ = env
    sysr = store.bind(SystemScope("seed"))
    tid = sysr.tenants.create_tenant(f"org-{uuid.uuid4().hex[:8]}")
    pid = store.bind(TenantScope(tid)).projects.add_project(tid, "web", "org/web")
    store.bind(TenantScope(tid)).findings.upsert_inventory(tid, pid, "PyPI", "jinja2", "2.0")
    assert store.bind(SYS).advisories.affected_tenants("PyPI", "jinja2") == [(tid, pid)]
    assert store.bind(SYS).advisories.affected_tenants("PyPI", "flask") == []
    for scope in [TenantScope(tid), TenantScope(tid, "a1"), PersonScope("a1"), PreAuthScope()]:
        with pytest.raises(ScopeViolation):
            store.bind(scope).advisories.affected_tenants("PyPI", "jinja2")


# 7. writes are system only (one test per write, so each dropped check fails on its own) ----------------------------
@pytest.mark.parametrize("scope", NON_SYSTEM, ids=repr)
def test_put_refused_outside_system(env, scope):
    store, _, _ = env
    with pytest.raises(ScopeViolation):
        store.bind(scope).advisories.put(_adv(1, aliases=["CVE-2026-0001"]), NOW, None)
    assert store.items.get(keys.advisory_head_key("GHSA-TEST-0001")) is None
    assert store.items.get(keys.advisory_package_key("PyPI", "pkg-1", "GHSA-TEST-0001")) is None


@pytest.mark.parametrize("scope", NON_SYSTEM, ids=repr)
def test_modify_refused_outside_system(env, scope):
    store, _, _ = env
    store.bind(SYS).advisories.put(_adv(1, aliases=["CVE-2026-0001"]), NOW, None)
    head = store.items.get(keys.advisory_head_key("GHSA-TEST-0001"))
    repo = store.bind(scope).advisories
    with pytest.raises(ScopeViolation):
        repo.put(_adv(1, name="evil", modified="2027-01-01T00:00:00Z"), NOW, None)
    with pytest.raises(ScopeViolation):
        repo.delete("GHSA-test-0001")
    with pytest.raises(ScopeViolation):
        repo.set_enrichment("CVE-2026-0001", True, 1.0)
    with pytest.raises(ScopeViolation):
        repo.put_explanation("GHSA-test-0001#m", {"x": 1})
    with pytest.raises(ScopeViolation):
        repo.sync_state()
    assert store.items.get(keys.advisory_head_key("GHSA-TEST-0001")) == head
    assert store.items.get(keys.enrichment_key("CVE-2026-0001")) is None
    assert store.items.get(keys.explanation_key("GHSA-TEST-0001", "m")) is None
    assert store.bind(SYS).advisories.by_package("PyPI", "evil") == []


def test_reads_refused_before_auth(env):
    repo = env[0].bind(PreAuthScope()).advisories
    for call in (lambda: repo.get("x"), lambda: repo.by_package("PyPI", "x"), lambda: repo.feed(None, 1),
                 lambda: repo.get_explanation("a#b")):
        with pytest.raises(ScopeViolation):
            call()


def test_key_parts_cannot_cross_fields(env):
    w = env[0].bind(SYS).advisories
    for bad in (_adv(1, name="a#b"), _adv(1, eco="Py#PI"), _adv(1, aliases=["CVE#1"]),
                Advisory("GHSA#x", [], "", [], "LOW")):
        with pytest.raises(ValueError):
            w.put(bad, NOW, None)


# 8. rate limiting ----------------------------------------------------------------------------------------------------
def test_rate_limited_writes_counts_items(item_backend):
    t, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        t[0] += s

    items = RateLimitedWrites(item_backend(), per_second=10, monotonic=lambda: t[0], sleep=sleep)
    store = ItemBackedStore(items, SALT, clock=Clock())
    w = store.bind(SYS).advisories
    for i in range(10):
        w.put(_adv(i, aliases=["CVE-2026-0001"]), NOW, None)  # each put writes several items
    assert items.written >= 30
    assert t[0] == pytest.approx((items.written - 10) / 10, abs=0.2)  # first burst of 10 free, then 10/s


def test_feed_holds_a_day_through_its_grace_and_never_enters_the_future(env):
    store, clock, _ = env
    w, r = store.bind(SYS).advisories, store.bind(TenantScope("t1")).advisories
    d13 = dt.datetime(2026, 11, 13, 23, 0, tzinfo=UTC)
    clock.now = dt.datetime(2026, 11, 14, 0, 5, tzinfo=UTC)  # the 13th is still inside its grace window
    w.put(_adv(1), d13, None)
    w.put(_adv(2), dt.datetime(2026, 11, 14, 0, 1, tzinfo=UTC), None)
    cur = encode_cursor({"day": "2026-11-13", "last": {}})
    items, cur = r.feed(cur, 50)
    assert [x["id"] for x in items] == ["GHSA-test-0001"]  # stays on the 13th
    w.put(_adv(3), d13 + dt.timedelta(minutes=59), None)  # a late write into the 13th
    items, cur = r.feed(cur, 50)
    assert [x["id"] for x in items] == ["GHSA-test-0003"]
    clock.now = dt.datetime(2026, 11, 14, 0, 20, tzinfo=UTC)
    items, cur = r.feed(cur, 50)
    assert [x["id"] for x in items] == ["GHSA-test-0002"]
    w.put(_adv(4), dt.datetime(2026, 11, 20, tzinfo=UTC), None)  # clock-skewed future day
    clock.now = dt.datetime(2026, 11, 15, 1, tzinfo=UTC)
    items, cur = r.feed(cur, 50)
    assert items == [] and decode_cursor(cur)["day"] <= "2026-11-15"


def test_delete_removes_aliases_so_a_shared_alias_falls_through(env):
    store, _, _ = env
    w = store.bind(SYS).advisories
    w.put(_adv(3, aliases=["CVE-2026-7777"]), NOW, None)
    w.put(_adv(7, aliases=["CVE-2026-7777"]), NOW, None)
    w.delete("GHSA-test-0003")
    assert w.get("CVE-2026-7777").id == "GHSA-test-0007"
