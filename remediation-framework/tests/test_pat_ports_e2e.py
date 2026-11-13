"""MCP personal access tokens end to end on EVERY storage backend (Postgres, the in-memory item engine, DynamoDB Local):
the parity of test_mcp_pat.py (which keeps its Postgres SQL probes) through the real web app (dev IdP browser login,
session cookie + CSRF), the real MCP server and the Service/worker, wired exactly as bootstrap wires them
(`build_pats(store)` over the storage port selected by REMEDIATION_STORE)."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from remediation import devidp
from remediation.accounts import pats as pats_mod
from remediation.accounts.pats import PREFIX, PatAccess, TokenRef, hash_token
from remediation.agents.llm import MockLLM
from remediation.api.app import create_app
from remediation.api.auth_routes import BrowserAuth, OIDCClient, RateLimiter
from remediation.auth import TokenValidator
from remediation.bootstrap import build_pats
from remediation.mcp.server import TOOLS
from remediation.mcp.server import create_app as create_mcp
from remediation.metering.entitlements import Entitlements
from remediation.registry import MirrorMetaClient
from remediation.scm.local import LocalSCM
from remediation.secrets import FileSecretProvider
from remediation.service import Service
from remediation.store.factory import open_store
from remediation.store.scopes import PersonScope, SystemScope
from remediation.worker import Worker
from conftest import KB, REPOS
from store_contract import SALT, Acc, ItemHooks, PostgresHooks, audit_events
from test_mcp_server import a_known_advisory, call, ok, rpc, tok
from test_metering_flow import API, CALLBACK, CLIENT, ISS, MCPR
from test_sessions_api import callback, start_login
from test_store_pats import Clock, Spy, _owner, backdate_use, delete_org, remove_member, stored_text

ACTIONS = {"fix_submit", "pr_open"}


@pytest.fixture(params=["postgres", "memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def w(request, store, mirror, tmp_path, monkeypatch):
    monkeypatch.setenv("DEV_IDP", "1")
    monkeypatch.setenv("PROFILE", "test")
    env, clock = None, Clock()
    if request.param == "postgres":
        from test_metering_flow import _kill_unfinished_jobs
        db, owner = request.getfixturevalue("db"), request.getfixturevalue("pg_urls")[0]
        _kill_unfinished_jobs(owner)
        ports = open_store("postgres", db=db, salt=SALT, backoff_base=0)
        hooks = PostgresHooks(db, owner)
    elif request.param == "memory":
        ports = open_store("memory", salt=SALT, backoff_base=0, clock=clock)
        hooks = ItemHooks("memory", ports)
    else:
        local = request.getfixturevalue("dynamodb_local")
        env = local.new_env()
        ports = open_store("dynamodb", client=local.client, env=env, salt=SALT, backoff_base=0, clock=clock)
        hooks = ItemHooks("dynamodb", ports)
    ports.test_backend, ports.test_hooks, ports.test_clock = request.param, hooks, clock
    hooks.seed_plans()
    idp = devidp.DevIdP(ISS)
    idp_http = TestClient(devidp.create_app(idp=idp, client_secret="dev-secret", code_clients={CLIENT: [CALLBACK]}),
                          base_url=ISS)
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"),
                  entitlements=Entitlements(ports))
    oidc = OIDCClient(issuer=ISS, client_id=CLIENT, authorize_url=ISS + "/authorize", token_url=ISS + "/token",
                      redirect_uri=CALLBACK, http=idp_http, jwks=idp.jwks())
    browser = BrowserAuth(oidc=oidc, store=ports, state_key=os.urandom(32), limiter=RateLimiter(rate=10_000),
                          metered=True)
    pats = build_pats(ports)                                     # exactly as bootstrap wires the API and the MCP server
    app = create_app(svc, TokenValidator(ISS, API, jwks=idp.jwks()), API, FileSecretProvider(tmp_path),
                     browser_auth=browser, store=ports, pats=pats)
    mcp = TestClient(create_mcp(svc, TokenValidator(ISS, MCPR, jwks=idp.jwks()), MCPR, pats=build_pats(ports)),
                     raise_server_exceptions=False)
    yield SimpleNamespace(backend=request.param, ports=ports, svc=svc, idp=idp, idp_http=idp_http, app=app, mcp=mcp,
                          acc=Acc(ports))
    if request.param == "postgres":
        _kill_unfinished_jobs(owner)
    elif env is not None:
        local.drop_env(env)


def person(w):
    c = TestClient(w.app, base_url=API, raise_server_exceptions=False)
    env = {"api": c, "idp_http": w.idp_http}
    assert callback(env, start_login(env)).status_code == 303
    me = c.get("/auth/me")
    assert me.status_code == 200, me.text
    c.headers["x-csrf-token"] = me.headers["x-csrf-token"]
    body = me.json()
    return SimpleNamespace(c=c, aid=body["account"]["id"], tenant=body["memberships"][0]["tenant_id"], me=body)


def project(p, repo="py-yamlish"):
    r = p.c.post("/api/projects", json={"name": repo, "repo": f"org/{repo}-{uuid.uuid4().hex[:6]}",
                                        "local_path": str(REPOS / repo)})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def usage(w, aid):
    return w.ports.bind(PersonScope(aid)).ledger.status(aid)


def drain(w, tenant, jid):
    wk = Worker(w.svc, "pat-worker", lease_seconds=60)
    for _ in range(20):
        j = w.svc.job(tenant, jid)
        if j["status"] in ("done", "dead"):
            return j
        wk.run_once()
    raise AssertionError("job did not finish")


def issue(p, label="laptop", **headers):
    r = p.c.post("/v1/mcp-tokens", json={"label": label}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def bearer(raw):
    return {"Authorization": "Bearer " + raw}


def tools(w, h):
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 200, r.text
    return {t["name"] for t in r.json()["result"]["tools"]}


def listed(p):
    return {t["id"]: t for t in p.c.get("/v1/mcp-tokens").json()}


def audit_text(w) -> list[str]:
    if w.backend == "postgres":
        return [r[0] for r in _owner(w.ports, "SELECT coalesce(tenant_id::text,'') || ' ' || actor || ' ' || action || ' ' || "
                                              "coalesce(resource,'') || ' ' || coalesce(detail::text,'') FROM audit_log")]
    return [json.dumps(e, default=str) for e in audit_events(w.ports)]


# ---------------------------------------------------------------- issuance
def test_issue_returns_the_secret_once_and_stores_only_its_hash(w):
    a = person(w)
    t = issue(a, "Claude Desktop")
    raw = t["token"]
    assert re.fullmatch(r"arpat_[A-Za-z0-9_-]{43}", raw)
    assert t["label"] == "Claude Desktop" and t["tenant_id"] == a.tenant
    assert t["last_used_at"] is None and t["revoked"] is False
    stored = stored_text(w.ports)
    assert hash_token(raw) in stored and raw[len(PREFIX):] not in stored
    r = a.c.get("/v1/mcp-tokens")
    assert r.status_code == 200 and raw not in r.text and "token_hash" not in r.text and hash_token(raw) not in r.text
    assert [x["id"] for x in r.json()] == [t["id"]] and "token" not in r.json()[0]
    assert issue(a, "second")["token"] != raw


def test_issuance_requires_a_session_and_csrf(w):
    a = person(w)
    anon = TestClient(w.app, base_url=API, raise_server_exceptions=False)
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}).status_code == 401
    assert anon.get("/v1/mcp-tokens").status_code == 401
    no_csrf = a.c.post("/v1/mcp-tokens", json={"label": "x"}, headers={"x-csrf-token": ""})
    assert no_csrf.status_code == 403 and no_csrf.json()["error"] == "invalid_csrf_token"
    jwt_h = {"Authorization": "Bearer " + w.idp.issue("u", a.tenant, API, ["projects:read"], extra={"account_id": a.aid})}
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}, headers=jwt_h).status_code == 401
    raw = issue(a)["token"]
    assert anon.get("/v1/mcp-tokens", headers=bearer(raw)).status_code == 401
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}, headers=bearer(raw)).status_code == 401
    t = next(iter(listed(a)))
    assert anon.delete(f"/v1/mcp-tokens/{t}", headers=bearer(raw)).status_code == 401
    assert a.c.delete(f"/v1/mcp-tokens/{t}", headers={"x-csrf-token": ""}).status_code == 403
    assert len(listed(a)) == 1 and not listed(a)[t]["revoked"]


@pytest.mark.parametrize("label", ["", "   ", "x" * 65, "bad\nlabel", "nul\x00"])
def test_bad_labels_are_refused(w, label):
    a = person(w)
    assert a.c.post("/v1/mcp-tokens", json={"label": label}).status_code == 422
    assert a.c.get("/v1/mcp-tokens").json() == []


def test_active_token_cap_at_the_route(w, monkeypatch):
    monkeypatch.setattr(pats_mod, "MAX_ACTIVE", 2)
    a = person(w)
    first = issue(a, "one")
    issue(a, "two")
    r = a.c.post("/v1/mcp-tokens", json={"label": "three"})
    assert r.status_code == 409 and r.json()["error"] == "token_limit"
    assert a.c.delete(f"/v1/mcp-tokens/{first['id']}").status_code == 204
    issue(a, "three")


# ---------------------------------------------------------------- end to end on the MCP server
def test_pat_works_end_to_end_with_real_tool_calls(w):
    a = person(w)
    pa = project(a)
    h = bearer(issue(a)["token"])
    init = rpc(w.mcp, h, "initialize")
    assert init.status_code == 200 and init.json()["result"]["serverInfo"]["name"] == "remediation-mcp"
    assert tools(w, h) == set(TOOLS)
    adv = a_known_advisory(w)
    assert ok(w, h, "advisories_search", query=adv.id)["items"][0]["id"] == adv.id
    assert {i["project_id"] for i in ok(w, h, "repos_affected")["items"]} == {pa}
    job = ok(w, h, "fix_submit", project_id=pa, idempotency_key=uuid.uuid4().hex)
    assert job["created"] is True and usage(w, a.aid).reserved == 1
    assert drain(w, a.tenant, job["job_id"])["outcome"] == "verified"
    assert ok(w, h, "job_status", job_id=job["job_id"])["status"] == "done"
    calls = [x for x in audit_text(w) if "mcp.call" in x and a.tenant in x]     # Postgres: audit_log is shared
    assert calls and all(f"account:{a.aid}" in x for x in calls)                 # actor = the person, not the token


def test_revoked_token_is_rejected_immediately(w):
    a = person(w)
    t = issue(a)
    h = bearer(t["token"])
    assert rpc(w.mcp, h, "tools/list").status_code == 200
    assert a.c.delete(f"/v1/mcp-tokens/{t['id']}").status_code == 204
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 401 and r.json()["error"] == "invalid_token"
    assert "resource_metadata=" in r.headers["www-authenticate"]
    got = listed(a)[t["id"]]
    assert got["revoked"] is True and got["revoked_at"]
    assert a.c.delete(f"/v1/mcp-tokens/{t['id']}").status_code == 204             # idempotent


@pytest.mark.parametrize("value", ["arpat_", "arpat_short", PREFIX + "A" * 43, PREFIX + "A" * 42 + "!",
                                   PREFIX + "A" * 44])
def test_unknown_or_malformed_pats_are_401_and_never_reach_jwt_validation(w, monkeypatch, value):
    seen = []
    real = TokenValidator.validate
    monkeypatch.setattr(TokenValidator, "validate", lambda self, t: seen.append(t) or real(self, t))
    r = rpc(w.mcp, bearer(value), "tools/list")
    assert r.status_code == 401 and seen == []


def test_deleted_account_pat_stops_working(w):
    a = person(w)
    t = issue(a)
    h = bearer(t["token"])
    assert rpc(w.mcp, h, "tools/list").status_code == 200
    w.acc.delete_account(a.aid)
    assert rpc(w.mcp, h, "tools/list").status_code == 401
    assert hash_token(t["token"]) not in stored_text(w.ports)                    # the audit keeps the id, not the token


def test_deleted_organisation_pat_stops_working(w):
    a, b = person(w), person(w)
    org = w.acc.create_org(a.aid, "doomed-" + uuid.uuid4().hex[:6])
    w.acc.accept_invite(b.aid, w.acc.invite(org, a.aid, b.me["account"]["email"], "member"))
    tb = issue(b, "b-in-org", **{"x-tenant-id": org})
    personal = issue(b, "b-personal")
    assert rpc(w.mcp, bearer(tb["token"]), "tools/list").status_code == 200
    delete_org(w.ports, org)
    assert rpc(w.mcp, bearer(tb["token"]), "tools/list").status_code == 401
    assert rpc(w.mcp, bearer(personal["token"]), "tools/list").status_code == 200
    assert set(listed(b)) == {personal["id"]}


# ---------------------------------------------------------------- isolation
def test_account_a_pat_can_never_reach_account_b(w):
    a, b = person(w), person(w)
    pa, pb = project(a), project(b)
    hb = tok(w, b)
    jb = ok(w, hb, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex)["job_id"]
    before_a, before_b = usage(w, a.aid), usage(w, b.aid)
    ta = issue(a)
    assert w.ports.bind(SystemScope("probe")).pats.lookup(ta["token"]) == TokenRef(ta["id"], a.aid, a.tenant)
    ha = bearer(ta["token"])
    assert {i["project_id"] for i in ok(w, ha, "repos_affected")["items"]} == {pa}
    nf = (True, {"error": "not_found"})
    assert call(w, ha, "repos_affected", project_id=pb) == nf
    assert call(w, ha, "propose_version", project_id=pb, package="acme-yamlish") == nf
    assert call(w, ha, "advisory_explain", advisory_id=a_known_advisory(w).id, project_id=pb) == nf
    assert call(w, ha, "job_status", job_id=jb) == nf
    assert call(w, ha, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex) == nf
    assert call(w, ha, "pr_open", job_id=jb) == nf
    assert usage(w, a.aid) == before_a and usage(w, b.aid) == before_b
    r = a.c.post("/v1/mcp-tokens", json={"label": "x"}, headers={"x-tenant-id": b.tenant})
    assert r.status_code == 403 and a.c.get("/v1/mcp-tokens").json()[0]["id"] == ta["id"]


def test_list_and_revoke_only_work_for_the_owner(w):
    a, b = person(w), person(w)
    ta = issue(a, "a-token")
    ha = bearer(ta["token"])
    assert b.c.get("/v1/mcp-tokens").json() == []
    assert b.c.delete(f"/v1/mcp-tokens/{ta['id']}").status_code == 404
    assert b.c.delete("/v1/mcp-tokens/not-a-uuid").status_code == 404
    assert b.c.delete(f"/v1/mcp-tokens/{uuid.uuid4()}").status_code == 404
    assert b.c.delete("/v1/mcp-tokens/x%23y").status_code == 404
    assert rpc(w.mcp, ha, "tools/list").status_code == 200
    assert PatAccess(w.ports).revoke(b.aid, ta["id"]) is None                     # below the route too
    assert PatAccess(w.ports).list(b.aid) == []
    assert listed(a)[ta["id"]]["revoked"] is False


# ---------------------------------------------------------------- live role
def test_pat_scopes_follow_the_live_role(w):
    a, b = person(w), person(w)
    w.acc.accept_invite(b.aid, w.acc.invite(a.tenant, a.aid, b.me["account"]["email"], "admin"))
    pid = project(a)
    t = issue(b, "b-in-a", **{"x-tenant-id": a.tenant})
    assert t["tenant_id"] == a.tenant
    h = bearer(t["token"])
    assert tools(w, h) >= ACTIONS
    assert {i["project_id"] for i in ok(w, h, "repos_affected")["items"]} == {pid}

    def set_role(role):
        w.acc.set_role(a.tenant, a.aid, b.aid, role)                              # the org owner, through the port

    set_role("viewer")                                                            # same token, no reissue
    names = tools(w, h)
    assert not (names & ACTIONS) and "repos_affected" in names
    r = rpc(w.mcp, h, "tools/call", {"name": "fix_submit",
                                     "arguments": {"project_id": pid, "idempotency_key": uuid.uuid4().hex}})
    assert r.status_code == 403 and usage(w, b.aid).reserved == 0
    set_role("member")
    assert "fix_submit" in tools(w, h) and "pr_open" not in tools(w, h)
    set_role("admin")
    assert tools(w, h) >= ACTIONS
    remove_member(w.ports, a.tenant, b.aid)                                       # removed from the org
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope"


# ---------------------------------------------------------------- last_used_at
def test_last_used_at_updates_on_use_and_is_best_effort(w, monkeypatch):
    a = person(w)
    t = issue(a)
    h = bearer(t["token"])
    assert listed(a)[t["id"]]["last_used_at"] is None
    assert rpc(w.mcp, h, "ping").status_code == 200
    first = listed(a)[t["id"]]["last_used_at"]
    assert first is not None
    assert rpc(w.mcp, h, "ping").status_code == 200
    assert listed(a)[t["id"]]["last_used_at"] == first                            # throttled
    backdate_use(w.ports, a.aid, t["id"])
    w.ports.test_clock.t += dt.timedelta(minutes=5)                               # items: the store clock moves on
    assert rpc(w.mcp, h, "ping").status_code == 200
    again = listed(a)[t["id"]]["last_used_at"]
    assert dt.datetime.fromisoformat(again) > dt.datetime.fromisoformat(first)    # bumped again after the window

    def boom(self, ref):
        raise RuntimeError("db down")
    monkeypatch.setattr(PatAccess, "touch", boom)
    assert rpc(w.mcp, h, "tools/list").status_code == 200                         # a failed bump never fails a call


# ---------------------------------------------------------------- the secret never leaks
def test_raw_secret_never_in_logs_audit_or_storage(w, caplog):
    caplog.set_level(logging.DEBUG)
    a = person(w)
    pid = project(a)
    t = issue(a, "leak-check")
    raw = t["token"]
    h = bearer(raw)
    ok(w, h, "repos_affected")
    ok(w, h, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)
    call(w, h, "job_status", job_id=str(uuid.uuid4()))
    assert a.c.delete(f"/v1/mcp-tokens/{t['id']}").status_code == 204
    assert rpc(w.mcp, h, "tools/list").status_code == 401
    secret = raw[len(PREFIX):]
    assert caplog.records and not [r for r in caplog.records if secret in r.getMessage() or secret in str(r.args)]
    assert secret not in caplog.text
    audit = audit_text(w)
    assert not [x for x in audit if secret in x]
    assert secret not in stored_text(w.ports)
    mine = [x for x in audit if t["id"] in x]
    assert any("mcp_token.create" in x and "leak-check" in x for x in mine)
    assert any("mcp_token.revoke" in x for x in mine)


# ---------------------------------------------------------------- JWT paths unaffected
def test_jwt_tokens_never_touch_the_pat_store(w, monkeypatch):
    a = person(w)
    seen = []
    real = PatAccess.lookup
    monkeypatch.setattr(PatAccess, "lookup", lambda self, raw: seen.append(raw) or real(self, raw))
    assert tools(w, tok(w, a)) == set(TOOLS)
    assert rpc(w.mcp, {"Authorization": "Bearer not.a.jwt"}, "tools/list").status_code == 401
    assert seen == []


def test_malformed_pat_never_reaches_the_store(w):
    with Spy(w.ports) as spy:
        assert rpc(w.mcp, bearer(PREFIX + "short"), "tools/list").status_code == 401
    assert not [c for c in spy.calls if "PAT" in " ".join(c) or "mcp_token" in " ".join(c)]


# ---------------------------------------------------------------- dashboard
def test_dashboard_has_the_mcp_tokens_section(w):
    a = person(w)
    shell = a.c.get("/app")
    assert shell.status_code == 200 and "MCP access tokens" in shell.text and "/v1/mcp-tokens" in shell.text
    assert "Copy this token now" in shell.text and "innerHTML" not in shell.text
