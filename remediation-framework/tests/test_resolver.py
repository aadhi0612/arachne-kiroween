import datetime as dt
from remediation.registry import VersionInfo
from remediation.resolver import resolve, Policy, plain_bump
from remediation.vulndb.store import VulnStore
from conftest import KB

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
D = lambda s: dt.datetime.fromisoformat(s + "T00:00:00+00:00")
store = VulnStore.load(KB / "vulndb")


def infos(*pairs): return [VersionInfo(v, D(t), prov) for v, t, prov in [(p + (True,))[:3] if len(p) == 2 else p for p in pairs]]


def test_lowest_safe_not_latest():
    r = resolve(store, "PyPI", "acme-yamlish", "1.0.0", infos(("1.0.0", "2023-01-01"), ("1.0.1", "2023-03-01"), ("1.1.0", "2024-01-01"), ("2.0.0", "2025-01-01")), Policy(), NOW)
    assert (r.status, r.chosen, r.major_bump) == ("fix_found", "1.0.1", False)


def test_skips_known_vulnerable_candidate_and_records_reason():
    r = resolve(store, "npm", "acme-templ", "2.3.0", infos(("2.3.0", "2023-01-01"), ("2.4.0", "2023-02-01"), ("2.3.1", "2023-02-02")), Policy(), NOW)
    assert r.chosen == "2.3.1"                       # same-major order is ascending: 2.3.1 < 2.4.0
    r2 = resolve(store, "npm", "acme-templ", "2.3.0", infos(("2.4.0", "2023-02-01")), Policy(), NOW)
    assert r2.status == "no_safe_candidate" and "FIX-2024-0004" in r2.rejected[0]["why"]


def test_cooldown_blocks_fresh_release():
    fresh = infos(("1.0.1", "2025-12-30"))
    r = resolve(store, "PyPI", "acme-yamlish", "1.0.0", fresh, Policy(cooldown_days=7), NOW)
    assert r.status == "no_safe_candidate" and "cooldown" in r.rejected[0]["why"]
    assert resolve(store, "PyPI", "acme-yamlish", "1.0.0", fresh, Policy(cooldown_days=0), NOW).chosen == "1.0.1"


def test_provenance_requirement():
    v = [VersionInfo("1.0.1", D("2023-01-01"), provenance=False)]
    assert resolve(store, "PyPI", "acme-yamlish", "1.0.0", v, Policy(require_provenance=True), NOW).status == "no_safe_candidate"
    assert resolve(store, "PyPI", "acme-yamlish", "1.0.0", v, Policy(require_provenance=False), NOW).chosen == "1.0.1"


def test_major_bump_flagged_when_only_fix_is_new_major():
    r = resolve(store, "npm", "acme-http", "1.5.0", infos(("1.5.0", "2022-01-01"), ("2.0.0", "2024-01-01")), Policy(), NOW)
    assert (r.chosen, r.major_bump) == ("2.0.0", True)


def test_no_fix_known_state():
    r = resolve(store, "PyPI", "acme-nofix", "0.9.0", infos(("0.9.0", "2022-01-01")), Policy(), NOW)
    assert r.status == "no_fix_known" and r.chosen is None


def test_prereleases_and_yanked_ignored():
    v = [VersionInfo("1.0.1rc1", D("2023-01-01")), VersionInfo("1.0.1", D("2023-01-01"), yanked=True), VersionInfo("1.1.0", D("2023-02-01"))]
    assert resolve(store, "PyPI", "acme-yamlish", "1.0.0", v, Policy(), NOW).chosen == "1.1.0"


def test_plain_bump_is_naive():
    assert plain_bump("npm", "2.3.0", infos(("2.3.0", "2023-01-01"), ("2.4.0", "2024-01-01"))) == "2.4.0"      # picks the vulnerable one
