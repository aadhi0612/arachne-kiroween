# ruff: noqa: F811  (the `w` fixture is imported from test_metering_flow and used as a parameter)
"""Authenticated MCP server: auth gate, read tools on seeded projects, metered action tools, isolation, rate limits.

Real Postgres (as rem_app), real dev IdP tokens, real browser-created accounts (personal organisations), metered
Service (Ledger + Entitlements), real pipeline on the seeded repos with the mock LLM (reuses test_metering_flow's `w`).
"""
import json
import time
import uuid

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from remediation import devidp
from remediation.api.auth_routes import RateLimiter
from remediation.auth import TokenValidator
from remediation.mcp.server import TOOLS, create_app as create_mcp
from test_metering_flow import ISS, MCPR, drain, events, person, project, submit, usage, w  # noqa: F401  (w is a fixture)

ALL = sorted({t["scope"] for t in TOOLS.values()})
READ = ["mcp:advisories.read", "mcp:repos.read"]


def tok(w, p, scopes=ALL, tenant=None, account=True, **kw):
    extra = {"account_id": p.aid} if account else None
    return {"Authorization": "Bearer " + w.idp.issue("mcp-user@example.com", tenant or p.tenant, MCPR, scopes, extra=extra, **kw)}


def rpc(client, h, method, params=None):
    return client.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}})


def call(w, h, name, client=None, **args):
    """tools/call -> (is_error, decoded JSON body)."""
    r = rpc(client or w.mcp, h, "tools/call", {"name": name, "arguments": args})
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return bool(res.get("isError")), json.loads(res["content"][0]["text"])


def ok(w, h, name, **args):
    is_err, body = call(w, h, name, **args)
    assert not is_err, body
    return body


def a_known_advisory(w):
    return w.svc.vulns.by_package("PyPI", "acme-yamlish")[0]


# ---------------------------------------------------------------- auth: no anonymous access
def test_public_endpoints_and_metadata(w):
    assert w.mcp.get("/healthz").json() == {"status": "ok"}
    prm = w.mcp.get("/.well-known/oauth-protected-resource").json()
    assert prm["resource"] == MCPR and prm["authorization_servers"] == [ISS] and set(prm["scopes_supported"]) == set(ALL)


@pytest.mark.parametrize("case", ["missing", "not_bearer", "garbage", "expired", "workbench_audience", "wrong_issuer",
                                  "attacker_key", "alg_none", "no_account_claim", "malformed_account"])
def test_bad_or_missing_tokens_are_401(w, case):
    a = person(w)
    good = {"iss": ISS, "sub": "u", "aud": MCPR, "exp": int(time.time()) + 300, "tenant_id": a.tenant, "scope": " ".join(ALL), "account_id": a.aid}
    h = {
        "missing": {},
        "not_bearer": {"Authorization": "Basic dXNlcjpwYXNz"},
        "garbage": {"Authorization": "Bearer not.a.jwt"},
        "expired": tok(w, a, ttl=-3600),
        "workbench_audience": {"Authorization": "Bearer " + w.idp.issue("u", a.tenant, "https://wb.test", ALL, extra={"account_id": a.aid})},
        "wrong_issuer": {"Authorization": "Bearer " + devidp.DevIdP("https://evil").issue("u", a.tenant, MCPR, ALL, extra={"account_id": a.aid})},
        "attacker_key": {"Authorization": "Bearer " + devidp.DevIdP(ISS).issue("u", a.tenant, MCPR, ALL, extra={"account_id": a.aid})},
        "alg_none": {"Authorization": "Bearer " + jwt.encode(good, key=None, algorithm="none")},
        "no_account_claim": tok(w, a, account=False),
        "malformed_account": {"Authorization": "Bearer " + w.idp.issue("u", a.tenant, MCPR, ALL, extra={"account_id": "nope"})},
    }[case]
    for method in ("initialize", "tools/list"):
        r = rpc(w.mcp, h, method)
        assert r.status_code == 401, (case, r.text)
        assert 'resource_metadata="https://mcp.test/.well-known/oauth-protected-resource"' in r.headers["www-authenticate"]
    r = rpc(w.mcp, h, "tools/call", {"name": "fix_submit", "arguments": {"project_id": str(uuid.uuid4()), "idempotency_key": "k" * 8}})
    assert r.status_code == 401 and usage(w, a.aid).reserved == 0


def test_account_must_be_a_member_of_the_token_tenant(w):
    a, b = person(w), person(w)
    r = rpc(w.mcp, tok(w, a, tenant=b.tenant), "tools/list")             # A's person, B's organisation
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope"
    r = rpc(w.mcp, tok(w, a, tenant=str(uuid.uuid4())), "tools/list")    # an organisation that does not exist
    assert r.status_code == 403


def test_deleted_account_token_stops_working(w):
    a = person(w)
    h = tok(w, a)
    assert rpc(w.mcp, h, "tools/list").status_code == 200
    w.acc.delete_account(a.aid)
    assert rpc(w.mcp, h, "tools/list").status_code == 403


def test_initialize_ping_and_scope_filtered_tools(w):
    a = person(w)
    init = rpc(w.mcp, tok(w, a), "initialize").json()["result"]
    assert init["serverInfo"]["name"] == "remediation-mcp" and "tools" in init["capabilities"]
    assert rpc(w.mcp, tok(w, a), "ping").json()["result"] == {}
    names = {t["name"] for t in rpc(w.mcp, tok(w, a), "tools/list").json()["result"]["tools"]}
    assert names == set(TOOLS)
    read = rpc(w.mcp, tok(w, a, READ), "tools/list").json()["result"]["tools"]
    assert {t["name"] for t in read} == {"advisories_latest", "advisories_search", "advisory_explain", "repos_affected",
                                         "propose_version", "scan_report", "job_status"} and all(t["annotations"]["readOnlyHint"] for t in read)
    r = rpc(w.mcp, tok(w, a, READ), "tools/call", {"name": "fix_submit", "arguments": {"project_id": str(uuid.uuid4()), "idempotency_key": "k" * 8}})
    assert r.status_code == 403 and "insufficient_scope" in r.json()["error"]["message"]


def test_org_role_still_applies_a_viewer_token_cannot_submit(w):
    a, b = person(w), person(w)
    w.acc.accept_invite(b.aid, w.acc.invite(a.tenant, a.aid, b.me["account"]["email"], "viewer"))
    pid = project(a)
    hb = tok(w, b, tenant=a.tenant)                                     # every MCP scope, but a viewer in A's org
    names = {t["name"] for t in rpc(w.mcp, hb, "tools/list").json()["result"]["tools"]}
    assert "fix_submit" not in names and "pr_open" not in names and "repos_affected" in names
    r = rpc(w.mcp, hb, "tools/call", {"name": "fix_submit", "arguments": {"project_id": pid, "idempotency_key": uuid.uuid4().hex}})
    assert r.status_code == 403
    assert usage(w, b.aid).reserved == 0 and usage(w, a.aid).reserved == 0


# ---------------------------------------------------------------- read tools on seeded data
def test_advisories_latest_pages_with_a_cursor(w):
    a = person(w)
    h = tok(w, a, READ)
    first = ok(w, h, "advisories_latest", limit=5)
    assert 1 <= len(first["items"]) <= 5 and first["next_cursor"]
    it = first["items"][0]
    assert {"id", "aliases", "summary", "severity", "ecosystems", "packages", "modified", "kev", "epss"} <= set(it)
    assert ok(w, h, "advisories_latest", since_cursor=first["next_cursor"])["items"] == []   # nothing newer yet
    feed = w.svc.vulns.feed()
    older = ok(w, h, "advisories_latest", since_cursor=_cursor(feed[0]), limit=100)
    assert [i["id"] for i in older["items"]] == [x.id for x in feed[1:101]]
    py = ok(w, h, "advisories_latest", ecosystem="pypi", limit=100)["items"]
    assert py and all("PyPI" in i["ecosystems"] for i in py)
    is_err, body = call(w, h, "advisories_latest", since_cursor="!!not-a-cursor")
    assert is_err and body["error"] == "invalid_argument"


def _cursor(adv):
    from remediation.mcp.server import _enc
    return _enc([adv.modified, adv.id])


def test_advisories_search_by_id_alias_and_package(w):
    a = person(w)
    h = tok(w, a, READ)
    adv = a_known_advisory(w)
    by_id = ok(w, h, "advisories_search", query=adv.id.lower())["items"]
    assert [i["id"] for i in by_id] == [adv.id]
    if adv.aliases:
        assert [i["id"] for i in ok(w, h, "advisories_search", query=adv.aliases[0])["items"]] == [adv.id]
    pkg = ok(w, h, "advisories_search", ecosystem="PyPI", package="Acme_Yamlish", version="1.0.0")["items"]
    hit = next(i for i in pkg if i["id"] == adv.id)
    assert hit["affected"] is True and hit["fixed_versions"] == ["1.0.1"] and hit["fix_state"] == "fixed"
    assert all(i["id"] != adv.id for i in ok(w, h, "advisories_search", ecosystem="PyPI", package="acme-yamlish", version="1.0.1")["items"])
    assert ok(w, h, "advisories_search", query="CVE-0000-00000")["items"] == []
    is_err, body = call(w, h, "advisories_search", package="acme-yamlish")       # ecosystem required
    assert is_err and body["error"] == "invalid_argument"
    is_err, body = call(w, h, "advisories_search")
    assert is_err and body["error"] == "invalid_argument"


def test_repos_affected_explain_and_propose_on_a_seeded_project(w):
    a = person(w)
    pid = project(a)
    h = tok(w, a, READ)
    res = ok(w, h, "repos_affected")
    assert res["errors"] == [] and res["projects_scanned"] == 1 and res["next_cursor"] is None
    f = next(i for i in res["items"] if i["package"] == "acme-yamlish")
    assert f["project_id"] == pid and f["fixed_versions"] == ["1.0.1"] and f["fix_state"] == "fixed"
    assert ok(w, h, "repos_affected", project_id=pid)["items"] == res["items"]
    ex = ok(w, h, "advisory_explain", advisory_id=f["advisory"], project_id=pid)
    assert ex["advisory_id"] == f["advisory"] and ex["generated_by"] == "template"
    assert any("upgrade to 1.0.1" in g for g in ex["fix_guidance"])
    assert ex["project"]["findings"][0]["package"] == "acme-yamlish"
    assert ok(w, h, "propose_version", project_id=pid, package="acme-yamlish")["chosen"] == "1.0.1"
    assert call(w, h, "advisory_explain", advisory_id="GHSA-none-none-none") == (True, {"error": "not_found"})
    assert usage(w, a.aid).reserved == 0                                  # reads are free


def test_repos_affected_pages_projects_and_isolates_a_failing_one(w, monkeypatch):
    a = person(w)
    pids = sorted([project(a), project(a, "py-nofix")])
    real = w.svc.find_affected
    bad = pids[0]
    monkeypatch.setattr(w.svc, "find_affected", lambda t, p: (_ for _ in ()).throw(RuntimeError("clone failed")) if p == bad else real(t, p))
    h = tok(w, a, READ)
    p1 = ok(w, h, "repos_affected", limit=1)
    p2 = ok(w, h, "repos_affected", limit=1, cursor=p1["next_cursor"])
    assert p2["next_cursor"] is None and p1["projects_scanned"] == p2["projects_scanned"] == 1
    errs = p1["errors"] + p2["errors"]
    assert [e["project_id"] for e in errs] == [bad] and errs[0]["error"] == "scan_failed"


def test_bad_arguments_are_structured_errors(w):
    a = person(w)
    h = tok(w, a)
    assert call(w, h, "job_status") == (True, {"error": "invalid_argument", "detail": "missing: job_id"})
    assert call(w, h, "job_status", job_id="'; drop table jobs; --") == (True, {"error": "not_found"})
    assert call(w, h, "job_status", job_id=str(uuid.uuid4()), extra=1)[1]["error"] == "invalid_argument"
    assert call(w, h, "fix_submit", project_id=str(uuid.uuid4()), idempotency_key="short")[1]["error"] == "invalid_argument"
    assert call(w, h, "advisories_latest", limit=1000)[1]["error"] == "invalid_argument"
    assert rpc(w.mcp, h, "tools/call", {"name": "nope"}).json()["error"]["code"] == -32602
    assert rpc(w.mcp, h, "resources/list").json()["error"]["code"] == -32601
    assert w.mcp.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": [1]}).status_code == 400
    assert w.mcp.post("/mcp", headers=h, json=[{"jsonrpc": "2.0", "id": 1, "method": "ping"}]).status_code == 400


# ---------------------------------------------------------------- metered action tools
def test_fix_submit_reserves_and_quota_exhausted_matches_the_web_402(w):
    a = person(w)
    pid = project(a)
    h = tok(w, a)
    keys = [uuid.uuid4().hex for _ in range(3)]
    for n, k in enumerate(keys, 1):
        out = ok(w, h, "fix_submit", project_id=pid, idempotency_key=k)
        assert out["created"] is True and out["usage"]["reserved"] == n and out["usage"]["remaining"] == 3 - n
    again = ok(w, h, "fix_submit", project_id=pid, idempotency_key=keys[0])          # idempotent: no 2nd reservation
    assert again["created"] is False and usage(w, a.aid).reserved == 3
    is_err, body = call(w, h, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)
    assert is_err and body["error"] == "quota_exhausted" and body["options"] == ["upgrade", "request_more", "wait"]
    web = submit(a, pid)
    assert web.status_code == 402 and web.json() == body                                # one shape on both surfaces
    assert usage(w, a.aid).reserved == 3
    with w.db.tenant(a.tenant) as c:
        acts = [r[0] for r in c.execute(text("SELECT action FROM audit_log WHERE resource='fix_submit'"))]
    assert acts.count("mcp.call") == 5


def test_pr_open_needs_approval_then_consumes_exactly_one_use(w):
    a = person(w)
    pid = project(a)
    h = tok(w, a)
    jid = ok(w, h, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)["job_id"]
    assert drain(w, a.tenant, jid)["outcome"] == "verified"
    st = ok(w, h, "job_status", job_id=jid)
    assert st["status"] == "done" and st["outcome"] == "verified" and st["approvals"] == {"open_pr": "pending"}
    assert st["versions"] and st["gates"] and all({"name", "status"} == set(g) for g in st["gates"])
    is_err, body = call(w, h, "pr_open", job_id=jid)
    assert is_err and body["error"] == "not_approved"
    assert usage(w, a.aid).consumed == 0
    w.svc.decide(a.tenant, jid, "open_pr", True, "human@example.com")
    pr1 = ok(w, h, "pr_open", job_id=jid)
    pr2 = ok(w, h, "pr_open", job_id=jid)
    assert pr1["url"] == pr2["url"] and pr1["usage"]["consumed"] == 1 and pr2["usage"]["consumed"] == 1
    s = usage(w, a.aid)
    assert (s.consumed, s.reserved, s.remaining) == (1, 0, 2)
    assert [e[0] for e in events(w, a.aid, jid)] == ["reserve", "consume"]


def test_fix_submit_on_a_frozen_or_foreign_org_is_refused_without_reserving(w, monkeypatch):
    a = person(w)
    pid = project(a)
    monkeypatch.setattr("remediation.store.postgres.PgAccountRepo.is_frozen", lambda self, t: True)  # Entitlements' port
    is_err, body = call(w, tok(w, a), "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)
    assert is_err and body == {"error": "org_frozen"} and usage(w, a.aid).reserved == 0


# ---------------------------------------------------------------- cross-account isolation
def test_account_a_cannot_see_or_affect_account_b(w):
    a, b = person(w), person(w)
    pa, pb = project(a), project(b)
    hb = tok(w, b)
    jb = ok(w, hb, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex)["job_id"]
    assert drain(w, b.tenant, jb)["outcome"] == "verified"
    w.svc.decide(b.tenant, jb, "open_pr", True, "human@example.com")
    before_b, before_a = usage(w, b.aid), usage(w, a.aid)
    with w.db.tenant(b.tenant) as c:
        b_jobs = c.execute(text("SELECT count(*) FROM jobs")).scalar()

    ha = tok(w, a)
    listed = ok(w, ha, "repos_affected")
    assert {i["project_id"] for i in listed["items"]} == {pa} and listed["projects_scanned"] == 1
    nf = (True, {"error": "not_found"})
    assert call(w, ha, "repos_affected", project_id=pb) == nf
    assert call(w, ha, "propose_version", project_id=pb, package="acme-yamlish") == nf
    assert call(w, ha, "advisory_explain", advisory_id=a_known_advisory(w).id, project_id=pb) == nf
    assert call(w, ha, "job_status", job_id=jb) == nf
    assert call(w, ha, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex) == nf
    assert call(w, ha, "pr_open", job_id=jb) == nf

    assert usage(w, a.aid) == before_a and usage(w, b.aid) == before_b                # nobody was charged
    with w.db.tenant(b.tenant) as c:
        assert c.execute(text("SELECT count(*) FROM jobs")).scalar() == b_jobs
        assert c.execute(text("SELECT status FROM approvals WHERE job_id=:j"), {"j": jb}).scalar() == "approved"
    assert ok(w, hb, "pr_open", job_id=jb)["created"] is True                          # B's own job still works


# ---------------------------------------------------------------- rate limiting (per person, reusing RateLimiter)
class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def test_rate_limit_per_person_and_recovers(w):
    clk = Clock()
    app = create_mcp(w.svc, TokenValidator(ISS, MCPR, jwks=w.idp.jwks()), MCPR,
                     limiter=RateLimiter(rate=3, per=60, clock=clk), action_limiter=RateLimiter(rate=1, per=3600, clock=clk))
    c = TestClient(app, raise_server_exceptions=False)
    a, b = person(w), person(w)
    pid = project(a)
    h, h2 = tok(w, a), tok(w, a, READ)              # two tokens of one person share one bucket
    assert not call(w, h, "advisories_latest", client=c)[0]
    assert not call(w, h2, "advisories_latest", client=c)[0]
    assert not call(w, h, "fix_submit", client=c, project_id=pid, idempotency_key=uuid.uuid4().hex)[0]
    is_err, body = call(w, h2, "advisories_latest", client=c)
    assert is_err and body["error"] == "rate_limited" and body["retry_after_seconds"] > 0
    r = rpc(c, h, "tools/list")
    assert r.status_code == 429 and "Retry-After" in r.headers
    assert not call(w, tok(w, b), "advisories_latest", client=c)[0]          # another person is unaffected
    clk.t += 60
    assert not call(w, h, "advisories_latest", client=c)[0]                   # bucket refilled
    is_err, body = call(w, h, "fix_submit", client=c, project_id=pid, idempotency_key=uuid.uuid4().hex)
    assert is_err and body["error"] == "rate_limited"                          # action bucket: 1/hour
    assert usage(w, a.aid).reserved == 1                                       # the refused call reserved nothing


# ---------------------------------------------------------------- fix round: event loop, pre-auth IP limit, body cap
def test_a_slow_tool_call_does_not_block_other_requests(w, monkeypatch):
    """Auth + dispatch run in the threadpool: while one call blocks in a tool, the event loop still serves others."""
    import threading
    a = person(w)
    project(a)
    entered, release, waited = threading.Event(), threading.Event(), {}

    def slow(tenant, pid):
        entered.set()
        waited["released"] = release.wait(timeout=10)     # True only if the ping below got through while we block
        return []
    monkeypatch.setattr(w.svc, "find_affected", slow)
    h = tok(w, a)
    with TestClient(create_mcp(w.svc, TokenValidator(ISS, MCPR, jwks=w.idp.jwks()), MCPR), raise_server_exceptions=False) as c:
        out = {}
        t = threading.Thread(target=lambda: out.update(r=rpc(c, h, "tools/call", {"name": "repos_affected", "arguments": {}})))
        t.start()
        assert entered.wait(timeout=10)
        assert rpc(c, h, "ping").json()["result"] == {}          # served on the shared loop while the tool blocks
        release.set()
        t.join(timeout=15)
    assert waited["released"] is True and out["r"].status_code == 200


class CountingValidator(TokenValidator):
    calls = 0

    def validate(self, token):
        type(self).calls += 1
        return super().validate(token)


def test_bad_tokens_are_ip_rate_limited_before_any_jwt_work(w):
    clk = Clock()
    v = CountingValidator(ISS, MCPR, jwks=w.idp.jwks())
    CountingValidator.calls = 0
    c = TestClient(create_mcp(w.svc, v, MCPR, ip_limiter=RateLimiter(rate=5, per=60, max_failures=3, failure_window=300, clock=clk)),
                   raise_server_exceptions=False)
    bad = {"Authorization": "Bearer not.a.jwt"}
    assert [rpc(c, bad, "ping").status_code for _ in range(3)] == [401, 401, 401]
    r = rpc(c, bad, "ping")                                   # IP now locked out: refused before validate()
    assert r.status_code == 429 and "Retry-After" in r.headers
    assert rpc(c, tok(w, person(w)), "ping").status_code == 429     # even a good token from that IP, until the window ends
    assert CountingValidator.calls == 3
    clk.t += 301                                              # failure window over; the bucket still bounds volume
    a = person(w)
    assert [rpc(c, tok(w, a), "ping").status_code for _ in range(5)] == [200] * 5
    assert rpc(c, tok(w, a), "ping").status_code == 429 and CountingValidator.calls == 8


def test_oversized_body_is_413_and_bad_args_are_not_audited(w):
    a = person(w)
    h = tok(w, a)
    c = TestClient(create_mcp(w.svc, TokenValidator(ISS, MCPR, jwks=w.idp.jwks()), MCPR, max_body=1024), raise_server_exceptions=False)
    r = rpc(c, h, "tools/call", {"name": "job_status", "arguments": {"job_id": "x" * 2048}})
    assert r.status_code == 413
    assert call(w, h, "job_status", job_id="x" * 5000)[1]["error"] == "invalid_argument"            # over maxLength
    assert call(w, h, "job_status", job_id=str(uuid.uuid4()), junk="y" * 100)[1]["error"] == "invalid_argument"
    with w.db.tenant(a.tenant) as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_log WHERE resource='job_status'")).scalar() == 0
    assert call(w, h, "job_status", job_id=str(uuid.uuid4())) == (True, {"error": "not_found"})     # valid: audited
    with w.db.tenant(a.tenant) as conn:
        assert conn.execute(text("SELECT count(*) FROM audit_log WHERE resource='job_status'")).scalar() == 1


def test_idempotency_hit_does_not_bypass_authorisation(w, monkeypatch):
    a = person(w)
    pid = project(a)
    h, key = tok(w, a), uuid.uuid4().hex
    assert ok(w, h, "fix_submit", project_id=pid, idempotency_key=key)["created"] is True
    monkeypatch.setattr("remediation.store.postgres.PgAccountRepo.is_frozen", lambda self, t: True)  # Entitlements' port
    is_err, body = call(w, h, "fix_submit", project_id=pid, idempotency_key=key)
    assert is_err and body == {"error": "org_frozen"}         # refused, the existing job id is not disclosed


def test_propose_version_names_a_repository_that_cannot_be_cloned_instead_of_internal_error(w, monkeypatch):
    a = person(w); pid = project(a); h = tok(w, a, READ)
    def boom(*args, **kw): raise RuntimeError("clone failed: fatal: repository not found (secret detail)")
    monkeypatch.setattr(w.svc, "propose_version", boom)
    is_err, body = call(w, h, "propose_version", project_id=pid, package="acme-yamlish")
    assert body["error"] == "scan_failed" and "secret detail" not in json.dumps(body)
