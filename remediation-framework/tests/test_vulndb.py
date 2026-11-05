import json, httpx, pytest
from remediation import versions as V
from remediation.vulndb.models import Advisory, affected_ranges, FixState
from remediation.vulndb.store import VulnStore, LicenseError
from remediation.vulndb.providers import OSVLiveProvider
from conftest import KB


def test_semver_and_pep440_ordering():
    assert V.cmp("npm", "1.2.10", "1.2.9") > 0 and V.cmp("npm", "1.0.0-rc.1", "1.0.0") < 0
    assert V.cmp("PyPI", "2022.12.07", "2022.12.7") == 0 and V.cmp("PyPI", "1.0.0rc1", "1.0.0") < 0
    assert V.is_prerelease("PyPI", "2.0.0b1") and V.is_prerelease("npm", "2.0.0-beta.1")


def _adv(events, eco="PyPI", name="Foo_Bar", versions=()):
    return Advisory("X-1", [], "s", [__import__("remediation.vulndb.models", fromlist=["Affected"]).Affected(eco, name.lower().replace("_", "-") if eco == "PyPI" else name, [{"type": "ECOSYSTEM", "events": events}], list(versions))], source="fixture", license="fixture")


def test_range_matching_and_name_normalisation():
    s = VulnStore([_adv([{"introduced": "1.0"}, {"fixed": "1.5"}])])
    assert s.lookup("PyPI", "Foo_Bar", "1.2")[0].fixed_versions == ["1.5"]     # normalised name
    assert not s.lookup("PyPI", "foo-bar", "1.5") and not s.lookup("PyPI", "foo-bar", "0.9")
    assert not s.lookup("npm", "foo-bar", "1.2")                               # ecosystem must match
    assert not s.lookup("PyPI", "foo", "1.2")                                  # no fuzzy / CPE-style matching


def test_no_fix_known_is_explicit_state_not_null():
    s = VulnStore([_adv([{"introduced": "0"}])])
    m = s.lookup("PyPI", "foo-bar", "3.0")[0]
    assert m.fix_state is FixState.NO_FIX_KNOWN and m.fixed_versions == []


def test_explicit_versions_list_does_not_shadow_ranges():     # regression for bug found while building the golden set
    s = VulnStore([_adv([{"introduced": "0"}, {"fixed": "2.0"}], versions=["1.0"])])
    assert s.lookup("PyPI", "foo-bar", "1.0")[0].fixed_versions == ["2.0"]


@pytest.mark.parametrize("bad", [dict(source="chainguard", license="CC-BY-4.0"), dict(source="ubuntu", license="CC-BY-SA-4.0"),
                                 dict(source="x", license="CC-BY-NC-ND-4.0")])
def test_excluded_sources_and_licences_rejected(bad):
    a = _adv([{"introduced": "0"}]); a.source, a.license = bad["source"], bad["license"]
    with pytest.raises(LicenseError): VulnStore([a])


def test_golden_set_size_attribution_and_internal_consistency():
    store = VulnStore.load(KB)
    docs = [json.loads(p.read_text()) for p in sorted(KB.glob("languages/*/golden/golden.json"))]
    doc = docs[0]; recs = [r for d in docs for r in d["records"]]
    assert 30 <= len(recs) <= 100
    assert doc["_meta"]["license"] == "CC-BY-4.0" and "GitHub Advisory" in doc["_meta"]["attribution"]
    for r in recs:     # each golden row must re-derive offline from the stored OSV data
        g = r["_golden"]; eco = r["affected"][0]["package"]["ecosystem"]; name = r["affected"][0]["package"]["name"]
        ms = [m for m in store.lookup(eco, name, g["from_version"]) if m.advisory.id == r["id"]]
        assert ms, r["id"]
        hits = [affected_ranges(x, g["from_version"]) for x in ms[0].advisory.affected if x.name == ms[0].package]
        fixed = next((h for h in hits if h), None)
        assert fixed and V.cmp(eco, fixed["fixed"], g["expected_fixed"]) == 0, (r["id"], fixed)


def test_kev_epss_are_separate_joins():
    store = VulnStore.load(KB)
    m = store.lookup("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert m and any(store.enrich(x)["kev"] for x in m)
    assert not any(a for a in store.all_advisories() if "kev" in a.__dict__)       # not embedded in the advisory
    assert 0.0 <= store.enrich(store.lookup("PyPI", "requests", "2.30.0")[0])["epss"] <= 1.0


def test_osv_provider_admits_only_ghsa_and_failures_are_contained():
    def handler(req):
        return httpx.Response(200, json={"vulns": [
            {"id": "GHSA-aaaa-bbbb-cccc", "summary": "x", "affected": [{"package": {"ecosystem": "PyPI", "name": "zzz"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}]},
            {"id": "SOME-OTHER-1", "affected": []}]})
    p = OSVLiveProvider(client=httpx.Client(transport=httpx.MockTransport(handler)))
    s = VulnStore([], providers=[p])
    ids = [m.advisory.id for m in s.lookup("PyPI", "zzz", "1")]
    assert ids == ["GHSA-aaaa-bbbb-cccc"]
    boom = OSVLiveProvider(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    assert VulnStore([], providers=[boom]).lookup("PyPI", "zzz", "1") == []      # provider outage does not raise
