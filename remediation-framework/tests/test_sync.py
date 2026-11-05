"""Upstream sync tests: recorded fixtures + mocked HTTP only. No token, no network."""
import csv, gzip, io, json, pathlib, subprocess, zipfile
import httpx, pytest
from remediation.sync import licenses, shards, osv_bulk, ghsa_graphql, ghsa_git, feeds, drift
from remediation.sync.osv_client import OSVClient
from remediation.sync.runner import run_sync
from remediation.sync.state import SyncState, staleness
from remediation.sync.http import make_client, get_with_retry
from remediation.vulndb.store import VulnStore
from conftest import KB

REC = pathlib.Path(__file__).parent / "recorded"
def J(n): return json.loads((REC / n).read_text())
def client(handler): return httpx.Client(transport=httpx.MockTransport(handler))


# ---------- OSV API client (recorded responses)
def test_osv_query_follows_pagination_and_sends_documented_body():
    full = J("osv_query_requests_2.19.0.json"); seen = []
    def h(req):
        body = json.loads(req.content); seen.append(body)
        if "page_token" not in body: return httpx.Response(200, json={"vulns": full["vulns"][:2], "next_page_token": "T1"})
        return httpx.Response(200, json={"vulns": full["vulns"][2:]})
    out = OSVClient(client=client(h)).query("PyPI", "requests", "2.19.0")
    assert len(out) == len(full["vulns"]) and seen[0] == {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.19.0"}
    assert seen[1]["page_token"] == "T1"


def test_osv_batch_chunks_at_1000_and_follows_per_query_tokens():
    calls = []
    def h(req):
        b = json.loads(req.content); calls.append((req.url.path, b))
        if req.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [({"vulns": [{"id": "A"}], "next_page_token": "x"} if i == 0 and len(calls) == 1 else {"vulns": []}) for i in range(len(b["queries"]))]})
        return httpx.Response(200, json={"vulns": [{"id": "B"}]})
    qs = [{"package": {"name": f"p{i}", "ecosystem": "PyPI"}, "version": "1"} for i in range(1500)]
    res = OSVClient(client=client(h)).query_batch(qs)
    assert len(res) == 1500 and res[0] == [{"id": "A"}, {"id": "B"}]
    sizes = [len(b["queries"]) for p, b in calls if p == "/v1/querybatch"]
    assert sizes == [1000, 500] and any(p == "/v1/query" for p, _ in calls)


def test_osv_get_vuln_and_batch_length_mismatch_is_an_error():
    c = OSVClient(client=client(lambda r: httpx.Response(200, json=J("osv_vuln.json"))))
    assert c.get_vuln("x")["id"].startswith(("GHSA", "PYSEC"))
    bad = OSVClient(client=client(lambda r: httpx.Response(200, json={"results": []})))
    with pytest.raises(ValueError): bad.query_batch([{"version": "1"}])


def test_client_paths_exist_in_committed_swagger_snapshot():
    snap = json.loads((KB / "vulndb/osv_swagger.snapshot.json").read_text())
    assert not drift.compare(snap, snap)["required_paths_missing"] and drift.compare(snap, snap)["same"]
    props = snap["definitions"]["v1Query"]["properties"]
    assert {"package", "version", "page_token"} <= set(props)
    assert "next_page_token" in snap["definitions"]["v1VulnerabilityList"]["properties"]
    assert (KB / "vulndb/osv_swagger.snapshot.sha256").read_text().strip() == drift.canonical_hash(snap)


def test_drift_detects_changes():
    snap = json.loads((KB / "vulndb/osv_swagger.snapshot.json").read_text())
    live = json.loads(json.dumps(snap)); live["paths"].pop("/v1/querybatch"); live["paths"]["/v2/new"] = {}
    r = drift.compare(snap, live)
    assert not r["same"] and r["paths_removed"] == ["/v1/querybatch"] and r["paths_added"] == ["/v2/new"] and r["required_paths_missing"] == ["/v1/querybatch"]


def test_http_client_prefers_http2_and_retries():
    assert make_client()._transport._pool._http2 is True        # h2 is a pinned dependency
    n = {"i": 0}
    def h(req):
        n["i"] += 1
        return httpx.Response(503) if n["i"] < 3 else httpx.Response(200, json={"ok": 1})
    waits = []
    assert get_with_retry(client(h), "GET", "http://x", sleep=waits.append).json() == {"ok": 1} and len(waits) == 2


# ---------- licence filter
@pytest.mark.parametrize("vid,ok", [("GHSA-aaaa-bbbb-cccc", True), ("PYSEC-2024-1", True), ("RUSTSEC-2024-0001", True), ("GO-2024-1", True),
                                    ("CGA-xxxx-yyyy", False), ("UBUNTU-CVE-2024-1", False), ("USN-1234-1", False), ("MAL-2026-1", False), ("DSA-1-1", False), ("weird", False)])
def test_licence_filter_default_deny(vid, ok):
    assert bool(licenses.admit(vid)) is ok
    if not ok: assert "Chainguard" in licenses.refusal_reason("CGA-1") and "Ubuntu" in licenses.refusal_reason("USN-1")


# ---------- bulk GCS sync
def bucket(records, csv_rows, zip_ids=None):
    def h(req):
        p = req.url.path
        if p.endswith("modified_id.csv"): return httpx.Response(200, text="\n".join(f"{t},{i}" for t, i in csv_rows) + "\n")
        if p.endswith("all.zip"):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w") as z:
                for i in (zip_ids or records): z.writestr(f"{i}.json", json.dumps(records[i]))
            return httpx.Response(200, content=b.getvalue())
        i = p.rsplit("/", 1)[1][:-5]
        return httpx.Response(200, json=records[i]) if i in records else httpx.Response(404)
    return client(h)


def test_bulk_full_then_incremental_with_highwater_and_licence_filter(tmp_path):
    recs = J("bulk_PyPI_records.json")
    rows = [(l.split(",")[0], l.split(",")[1]) for l in (REC / "modified_id_PyPI.csv").read_text().splitlines()]
    st = SyncState(tmp_path / "state.json")
    s1 = osv_bulk.sync_ecosystem(bucket(recs, rows), "PyPI", tmp_path, st)
    assert s1["mode"] == "full" and s1["admitted"] == 1 and s1["rejected"].get("unreviewed licence for id prefix MAL") == 5
    assert st.get("osv-bulk", "PyPI", "hwm") == rows[0][0]
    assert list(shards.read(tmp_path, "osv-bulk", "PyPI")) == ["GHSA-p3fp-8748-vqfq"]
    # nothing newer -> incremental run fetches nothing; mark unchanged
    s2 = osv_bulk.sync_ecosystem(bucket(recs, rows), "PyPI", tmp_path, st)
    assert s2["mode"] == "incremental" and s2["fetched"] == 0
    # a new record appears upstream (modified after the mark): only it is fetched
    new = {"id": "PYSEC-2099-1", "modified": "2099-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "PyPI", "name": "foo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}]}]}
    recs2 = {**recs, "PYSEC-2099-1": new}; rows2 = [("2099-01-01T00:00:00Z", "PYSEC-2099-1"), *rows]
    fetched = []
    base = bucket(recs2, rows2)
    s3 = osv_bulk.sync_ecosystem(client(lambda r: (fetched.append(r.url.path), base._transport.handle_request(r))[1]), "PyPI", tmp_path, st)
    assert s3["fetched"] == 1 and any(p.endswith("PYSEC-2099-1.json") for p in fetched) and not any(p.endswith("all.zip") for p in fetched)
    assert set(shards.read(tmp_path, "osv-bulk", "PyPI")) == {"GHSA-p3fp-8748-vqfq", "PYSEC-2099-1"}


def test_bulk_withdrawn_removes_and_failure_keeps_last_good(tmp_path):
    rec = {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2024-01-02T00:00:00Z", "affected": []}
    st = SyncState(tmp_path / "s.json")
    osv_bulk.sync_ecosystem(bucket({rec["id"]: rec}, [("2024-01-02T00:00:00Z", rec["id"])]), "npm", tmp_path, st)
    assert "GHSA-aaaa-bbbb-cccc" in shards.read(tmp_path, "osv-bulk", "npm")
    w = {**rec, "modified": "2024-02-01T00:00:00Z", "withdrawn": "2024-02-01T00:00:00Z"}
    osv_bulk.sync_ecosystem(bucket({rec["id"]: w}, [("2024-02-01T00:00:00Z", rec["id"])]), "npm", tmp_path, st)
    assert shards.read(tmp_path, "osv-bulk", "npm") == {}
    # outage mid-run: exception, hwm NOT advanced, existing shard intact
    before = st.get("osv-bulk", "npm", "hwm")
    with pytest.raises(Exception):
        osv_bulk.sync_ecosystem(client(lambda r: httpx.Response(200, text="2099-01-01T00:00:00Z,GHSA-zzzz-zzzz-zzzz\n") if r.url.path.endswith("csv") else httpx.Response(404)), "npm", tmp_path, st)
    assert st.get("osv-bulk", "npm", "hwm") == before


# ---------- GHSA GraphQL (synthetic responses shaped from GitHub's published schema; NOT recorded from the live API)
def node(i, upd, rng="< 2.0.0", reviewed=True, withdrawn=None, more=False):
    return {"ghsaId": i, "summary": "s", "description": "d", "severity": "HIGH", "publishedAt": "2024-01-01T00:00:00Z", "updatedAt": upd,
            "withdrawnAt": withdrawn, "githubReviewedAt": "2024-01-01T00:00:00Z" if reviewed else None, "classification": "GENERAL",
            "identifiers": [{"type": "GHSA", "value": i}, {"type": "CVE", "value": "CVE-2024-0001"}], "references": [{"url": "https://x"}],
            "vulnerabilities": {"pageInfo": {"hasNextPage": more, "endCursor": "v1"}, "nodes": [{"package": {"ecosystem": "PIP", "name": "Foo_Bar"}, "vulnerableVersionRange": rng, "firstPatchedVersion": {"identifier": "2.0.0"}}]}}


def gql_server(pages, extra_vulns=None, log=None):
    def h(req):
        assert req.headers["authorization"] == "Bearer tok-from-secret-store"
        b = json.loads(req.content); v = b["variables"]; log is not None and log.append(b)
        if "securityAdvisory(" in b["query"]:
            return httpx.Response(200, json={"data": {"securityAdvisory": {"vulnerabilities": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": extra_vulns}}}})
        i = 0 if not v["after"] else int(v["after"])
        return httpx.Response(200, json={"data": {"securityAdvisories": {"pageInfo": {"hasNextPage": i + 1 < len(pages), "endCursor": str(i + 1)},
                                                                         "edges": [{"cursor": "c", "node": n} for n in pages[i]]}}})
    return h


def test_graphql_query_uses_verified_schema_names():
    q = ghsa_graphql.QUERY
    for tok in ("securityAdvisories(", "updatedSince", "orderBy: {field: UPDATED_AT, direction: DESC}", "pageInfo { hasNextPage endCursor }", "edges { cursor node", "githubReviewedAt", "vulnerableVersionRange", "firstPatchedVersion { identifier }"):
        assert tok in q


def test_range_conversion():
    assert ghsa_graphql.range_to_events(">= 1.0.0, < 1.2.3") == ([{"introduced": "1.0.0"}, {"fixed": "1.2.3"}], [])
    assert ghsa_graphql.range_to_events("<= 2.0") == ([{"introduced": "0"}, {"last_affected": "2.0"}], [])
    assert ghsa_graphql.range_to_events("= 1.5") == ([], ["1.5"])
    with pytest.raises(ValueError): ghsa_graphql.range_to_events("~> 1.0")


def test_graphql_sync_paginates_filters_unreviewed_withdrawn_and_sets_mark(tmp_path):
    pages = [[node("GHSA-1111-1111-1111", "2024-05-01T00:00:00Z"), node("GHSA-2222-2222-2222", "2024-04-01T00:00:00Z", reviewed=False)],
             [node("GHSA-3333-3333-3333", "2024-03-01T00:00:00Z", withdrawn="2024-03-02T00:00:00Z"), node("GHSA-4444-4444-4444", "2024-02-01T00:00:00Z", more=True)]]
    log = []
    extra = [{"package": {"ecosystem": "PIP", "name": "other"}, "vulnerableVersionRange": "< 9", "firstPatchedVersion": None}]
    p = ghsa_graphql.GhsaGraphQL(lambda: "tok-from-secret-store", client(gql_server(pages, extra, log)))
    st = SyncState(tmp_path / "s.json")
    stats = ghsa_graphql.sync(p, tmp_path, st)
    assert stats["fetched"] == 4 and stats["admitted"] == 2 and stats["skipped_unreviewed"] == 1 and stats["withdrawn"] == 1
    got = shards.read(tmp_path, "ghsa-graphql", "PyPI")
    assert set(got) == {"GHSA-1111-1111-1111", "GHSA-4444-4444-4444"} and len(got["GHSA-4444-4444-4444"]["affected"]) == 2     # nested vulnerabilities followed
    assert st.get("ghsa-graphql", "hwm") == "2024-05-01T00:00:00Z"
    log.clear(); ghsa_graphql.sync(p, tmp_path, st)
    assert log[0]["variables"]["since"] == "2024-05-01T00:00:00Z"          # incremental: only advisories updated since the mark


def test_graphql_auth_failure_and_graphql_errors(tmp_path):
    bad = ghsa_graphql.GhsaGraphQL(lambda: "t", client(lambda r: httpx.Response(401)))
    with pytest.raises(ghsa_graphql.GraphQLError): list(bad.fetch_since(None))
    err = ghsa_graphql.GhsaGraphQL(lambda: "t", client(lambda r: httpx.Response(200, json={"errors": [{"message": "boom"}]})))
    with pytest.raises(ghsa_graphql.GraphQLError): list(err.fetch_since(None))


# ---------- GHSA unauthenticated git path (local git repo, no network)
def make_git_repo(tmp_path):
    repo = tmp_path / "upstream"; d = repo / "advisories/github-reviewed/2024/01/GHSA-aaaa-aaaa-aaaa"; d.mkdir(parents=True)
    rec = {"id": "GHSA-aaaa-aaaa-aaaa", "modified": "2024-01-05T00:00:00Z", "aliases": ["CVE-2024-1"], "summary": "s",
           "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}]}]}
    (d / "GHSA-aaaa-aaaa-aaaa.json").write_text(json.dumps(rec))
    for c in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]): subprocess.run(["git", *c], cwd=repo, check=True, capture_output=True)
    return repo, rec


def test_ghsa_git_path_works_without_token_and_is_incremental(tmp_path):
    repo, rec = make_git_repo(tmp_path); data = tmp_path / "data"; st = SyncState(data / "state.json")
    s1 = ghsa_git.sync(data, st, data / "cache", repo_url=f"file://{repo}")
    assert s1["mode"] == "full" and s1["admitted"] == 1 and "GHSA-aaaa-aaaa-aaaa" in shards.read(data, "ghsa-git", "npm")
    s2 = ghsa_git.sync(data, st, data / "cache", repo_url=f"file://{repo}")
    assert s2["mode"] == "incremental" and s2["admitted"] == 0
    # upstream edit with a newer modified -> picked up
    p = repo / "advisories/github-reviewed/2024/01/GHSA-aaaa-aaaa-aaaa/GHSA-aaaa-aaaa-aaaa.json"
    p.write_text(json.dumps({**rec, "modified": "2024-02-01T00:00:00Z", "summary": "changed"}))
    for c in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "y"]): subprocess.run(["git", *c], cwd=repo, check=True, capture_output=True)
    s3 = ghsa_git.sync(data, st, data / "cache", repo_url=f"file://{repo}")
    assert s3["admitted"] == 1 and shards.read(data, "ghsa-git", "npm")["GHSA-aaaa-aaaa-aaaa"]["summary"] == "changed"


# ---------- KEV / EPSS
def test_kev_refresh_writes_csv_joins_into_store_and_skips_unchanged(tmp_path):
    kev = J("kev_sample.json"); out = tmp_path / "kev.csv"; st = SyncState(tmp_path / "s.json")
    c = client(lambda r: httpx.Response(200, json=kev, headers={"etag": '"v1"'}))
    assert feeds.sync_kev(c, st, out)["status"] == "updated"
    rows = list(csv.DictReader(out.open())); assert {r["cveID"] for r in rows} == {v["cveID"] for v in kev["vulnerabilities"]}
    assert feeds.sync_kev(c, st, out)["status"] == "same_version"
    seen = []; feeds.sync_kev(client(lambda r: (seen.append(r.headers.get("if-none-match")), httpx.Response(304))[1]), st, out)
    assert seen == ['"v1"']
    with pytest.raises(ValueError): feeds.sync_kev(client(lambda r: httpx.Response(200, json={"vulnerabilities": []})), SyncState(tmp_path / "x.json"), tmp_path / "bad.csv")
    assert not (tmp_path / "bad.csv").exists()          # empty feed never overwrites


def test_epss_refresh_filters_and_skips_same_score_date(tmp_path):
    raw = gzip.compress((REC / "epss_sample.csv").read_bytes()); out = tmp_path / "epss.csv"; st = SyncState(tmp_path / "s.json")
    c = client(lambda r: httpx.Response(200, content=raw))
    r = feeds.sync_epss(c, st, out, only_cves={"CVE-2021-44228"})
    assert r["status"] == "updated" and r["rows"] == 1 and r["score_date"].startswith("2026-")
    assert feeds.sync_epss(c, st, out)["status"] == "same_score_date"
    store = VulnStore([], epss={x["cve"]: float(x["epss"]) for x in csv.DictReader(out.open())})
    assert store.epss["CVE-2021-44228"] > 0.9
    with pytest.raises(ValueError): feeds.sync_epss(client(lambda r: httpx.Response(200, content=b"garbage")), SyncState(tmp_path / "y.json"), tmp_path / "e2.csv")


# ---------- runner: isolation, safe degradation, synced data feeds the store
def test_runner_isolates_failures_keeps_last_good_and_records(tmp_path):
    kb = tmp_path / "kb"; (kb / "vulndb").mkdir(parents=True); (kb / "languages").mkdir()
    rec = {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2024-01-02T00:00:00Z", "aliases": ["CVE-2024-9"],
           "affected": [{"package": {"ecosystem": "PyPI", "name": "zed"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3"}]}]}]}
    ok = bucket({rec["id"]: rec}, [("2024-01-02T00:00:00Z", rec["id"])])
    runs = []
    rep = run_sync(["osv"], data_dir=tmp_path / "d", kb=kb, http=ok, ecosystems=["PyPI"], record=lambda *a: runs.append(a))
    assert rep["ok"] and runs[0][1] == "ok"
    store = VulnStore.load(kb, synced_dir=tmp_path / "d")
    assert store.lookup("PyPI", "zed", "1.0")[0].fixed_versions == ["3"]          # synced data is live in the store
    down = client(lambda r: httpx.Response(500))
    rep2 = run_sync(["osv", "kev"], data_dir=tmp_path / "d", kb=kb, http=down, ecosystems=["PyPI"], record=lambda *a: runs.append(a), kev_url="http://x/kev")
    assert not rep2["ok"] and {s["status"] for s in rep2["sources"].values()} == {"failed"}
    assert VulnStore.load(kb, synced_dir=tmp_path / "d").lookup("PyPI", "zed", "1.0")        # last good data still served
    assert [r[1] for r in runs] == ["ok", "failed", "failed"]


def test_runner_ghsa_auto_uses_git_without_token(tmp_path):
    from remediation.secrets import FileSecretProvider
    repo, _ = make_git_repo(tmp_path); kb = tmp_path / "kb"; (kb / "vulndb").mkdir(parents=True); (kb / "languages").mkdir()
    rep = run_sync(["ghsa"], data_dir=tmp_path / "d", kb=kb, secrets=FileSecretProvider(tmp_path / "nosecrets"), ghsa_repo=f"file://{repo}")
    assert rep["sources"]["ghsa"]["stats"]["path"] == "git" and rep["ok"]


def test_synced_licence_violations_cannot_enter_store(tmp_path):
    shards.merge(tmp_path, "osv-bulk", "PyPI", [{"id": "CGA-xxxx-yyyy-zzzz", "affected": [{"package": {"ecosystem": "PyPI", "name": "q"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}])
    kb = tmp_path / "kb"; (kb / "languages").mkdir(parents=True)
    assert VulnStore.load(kb, synced_dir=tmp_path).lookup("PyPI", "q", "1") == []


def test_staleness_helper():
    import datetime as dt
    now = dt.datetime(2026, 1, 3, tzinfo=dt.timezone.utc)
    assert staleness("2026-01-02T00:00:00+00:00", 48, now)["stale"] is False
    assert staleness("2025-12-20T00:00:00+00:00", 48, now)["stale"] is True and staleness(None, 48, now)["stale"] is True
