# ruff: noqa: F811  (the `w` fixture is imported from test_metering_flow and used as a parameter)
"""MCP personal access tokens: issuance/list/revoke (session + CSRF only), PAT auth on the MCP server, live-role scopes,
cross-account isolation, last_used_at, and no raw secret in logs, audit or storage.

Real Postgres (as rem_app), real dev IdP + browser sessions, metered Service (reuses test_metering_flow's `w`).
"""
import logging
import re
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from remediation.accounts.pats import PREFIX, PatStore, hash_token
from remediation.auth import TokenValidator
from remediation.mcp.server import TOOLS
from test_mcp_server import a_known_advisory, call, ok, rpc, tok
from test_metering_flow import API, drain, person, project, usage, w  # noqa: F401  (w is a fixture)

ACTIONS = {"fix_submit", "pr_open"}


def issue(p, label="laptop", **headers):
    r = p.c.post("/v1/mcp-tokens", json={"label": label}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def bearer(raw): return {"Authorization": "Bearer " + raw}


def tools(w, h):
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 200, r.text
    return {t["name"] for t in r.json()["result"]["tools"]}


def row(w, aid, tid):
    with w.db.account(aid) as c:
        return c.execute(text("SELECT * FROM mcp_tokens WHERE id = :i"), {"i": tid}).first()


# ---------------------------------------------------------------- issuance
def test_issue_returns_the_secret_once_and_stores_only_its_hash(w):
    a = person(w)
    t = issue(a, "Claude Desktop")
    raw = t["token"]
    assert re.fullmatch(r"arpat_[A-Za-z0-9_-]{43}", raw) and raw.startswith(PREFIX)
    assert t["label"] == "Claude Desktop" and t["tenant_id"] == a.tenant          # personal org by default
    assert t["last_used_at"] is None and t["revoked"] is False
    r = row(w, a.aid, t["id"])
    assert r.token_hash == hash_token(raw) and raw not in [str(v) for v in r]
    listed = a.c.get("/v1/mcp-tokens")
    assert listed.status_code == 200 and raw not in listed.text and "token_hash" not in listed.text
    assert [x["id"] for x in listed.json()] == [t["id"]] and "token" not in listed.json()[0]
    assert issue(a, "second")["token"] != raw                                      # fresh secret per token


def test_issuance_requires_a_session_and_csrf(w):
    a = person(w)
    anon = TestClient(w.app, base_url=API, raise_server_exceptions=False)
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}).status_code == 401
    assert anon.get("/v1/mcp-tokens").status_code == 401
    # session cookie but no CSRF header
    no_csrf = a.c.post("/v1/mcp-tokens", json={"label": "x"}, headers={"x-csrf-token": ""})
    assert no_csrf.status_code == 403 and no_csrf.json()["error"] == "invalid_csrf_token"
    # a bearer credential (even a valid API JWT for this person) cannot mint a token
    jwt_h = {"Authorization": "Bearer " + w.idp.issue("u", a.tenant, API, ["projects:read"], extra={"account_id": a.aid})}
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}, headers=jwt_h).status_code == 401
    # nor can a PAT
    raw = issue(a)["token"]
    assert anon.get("/v1/mcp-tokens", headers=bearer(raw)).status_code == 401
    assert anon.post("/v1/mcp-tokens", json={"label": "x"}, headers=bearer(raw)).status_code == 401
    assert len(a.c.get("/v1/mcp-tokens").json()) == 1


@pytest.mark.parametrize("label", ["", "   ", "x" * 65, "bad\nlabel", "nul\x00"])
def test_bad_labels_are_refused(w, label):
    a = person(w)
    assert a.c.post("/v1/mcp-tokens", json={"label": label}).status_code == 422
    assert a.c.get("/v1/mcp-tokens").json() == []


def test_active_token_cap(w, monkeypatch):
    monkeypatch.setattr("remediation.accounts.pats.MAX_ACTIVE", 2)
    a = person(w)
    first = issue(a, "one")
    issue(a, "two")
    r = a.c.post("/v1/mcp-tokens", json={"label": "three"})
    assert r.status_code == 409 and r.json()["error"] == "token_limit"
    assert a.c.delete(f"/v1/mcp-tokens/{first['id']}").status_code == 204
    issue(a, "three")                                                              # revoked ones do not count


# ---------------------------------------------------------------- end to end on the MCP server
def test_pat_works_end_to_end_with_real_tool_calls(w):
    a = person(w)
    pa = project(a)
    h = bearer(issue(a)["token"])
    init = rpc(w.mcp, h, "initialize")
    assert init.status_code == 200 and init.json()["result"]["serverInfo"]["name"] == "remediation-mcp"
    assert tools(w, h) == set(TOOLS)                                               # owner of the personal org
    adv = a_known_advisory(w)
    assert ok(w, h, "advisories_search", query=adv.id)["items"][0]["id"] == adv.id
    listed = ok(w, h, "repos_affected")
    assert {i["project_id"] for i in listed["items"]} == {pa}
    job = ok(w, h, "fix_submit", project_id=pa, idempotency_key=uuid.uuid4().hex)  # metered like every other path
    assert job["created"] is True and usage(w, a.aid).reserved == 1
    assert drain(w, a.tenant, job["job_id"])["outcome"] == "verified"
    assert ok(w, h, "job_status", job_id=job["job_id"])["status"] == "done"
    with w.db.tenant(a.tenant) as c:                                               # actor = the person, not the token
        actors = {r.actor for r in c.execute(text("SELECT actor FROM audit_log WHERE action='mcp.call' ORDER BY id DESC LIMIT 5"))}
    assert actors == {f"account:{a.aid}"}


def test_revoked_token_is_rejected(w):
    a = person(w)
    t = issue(a)
    h = bearer(t["token"])
    assert rpc(w.mcp, h, "tools/list").status_code == 200
    assert a.c.delete(f"/v1/mcp-tokens/{t['id']}").status_code == 204
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 401 and r.json()["error"] == "invalid_token"
    assert "resource_metadata=" in r.headers["www-authenticate"]
    listed = a.c.get("/v1/mcp-tokens").json()
    assert listed[0]["revoked"] is True and listed[0]["revoked_at"]
    assert a.c.delete(f"/v1/mcp-tokens/{t['id']}").status_code == 204             # idempotent


@pytest.mark.parametrize("value", ["arpat_", "arpat_short", PREFIX + "A" * 43, PREFIX + "A" * 42 + "!", PREFIX + "A" * 44])
def test_unknown_or_malformed_pats_are_401_and_never_reach_jwt_validation(w, monkeypatch, value):
    seen = []
    real = TokenValidator.validate
    monkeypatch.setattr(TokenValidator, "validate", lambda self, t: seen.append(t) or real(self, t))
    r = rpc(w.mcp, bearer(value), "tools/list")
    assert r.status_code == 401 and seen == []


def test_deleted_account_pat_stops_working(w):
    a = person(w)
    h = bearer(issue(a)["token"])
    assert rpc(w.mcp, h, "tools/list").status_code == 200
    w.acc.delete_account(a.aid)
    assert rpc(w.mcp, h, "tools/list").status_code == 401


# ---------------------------------------------------------------- isolation
def test_account_a_pat_can_never_reach_account_b(w):
    a, b = person(w), person(w)
    pa, pb = project(a), project(b)
    hb = tok(w, b)
    jb = ok(w, hb, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex)["job_id"]
    before_a, before_b = usage(w, a.aid), usage(w, b.aid)

    ha = bearer(issue(a)["token"])
    listed = ok(w, ha, "repos_affected")
    assert {i["project_id"] for i in listed["items"]} == {pa}
    nf = (True, {"error": "not_found"})
    assert call(w, ha, "repos_affected", project_id=pb) == nf
    assert call(w, ha, "propose_version", project_id=pb, package="acme-yamlish") == nf
    assert call(w, ha, "advisory_explain", advisory_id=a_known_advisory(w).id, project_id=pb) == nf
    assert call(w, ha, "job_status", job_id=jb) == nf
    assert call(w, ha, "fix_submit", project_id=pb, idempotency_key=uuid.uuid4().hex) == nf
    assert call(w, ha, "pr_open", job_id=jb) == nf
    assert usage(w, a.aid) == before_a and usage(w, b.aid) == before_b
    # A cannot pin a token to B's organisation either
    r = a.c.post("/v1/mcp-tokens", json={"label": "x"}, headers={"x-tenant-id": b.tenant})
    assert r.status_code == 403


def test_list_and_revoke_only_work_for_the_owner(w):
    a, b = person(w), person(w)
    ta = issue(a, "a-token")
    ha = bearer(ta["token"])
    assert b.c.get("/v1/mcp-tokens").json() == []                                 # B sees none of A's
    assert b.c.delete(f"/v1/mcp-tokens/{ta['id']}").status_code == 404           # nor can revoke them
    assert b.c.delete("/v1/mcp-tokens/not-a-uuid").status_code == 404
    assert b.c.delete(f"/v1/mcp-tokens/{uuid.uuid4()}").status_code == 404
    assert rpc(w.mcp, ha, "tools/list").status_code == 200                        # still live
    assert PatStore(w.db).revoke(b.aid, ta["id"]) is None                        # RLS holds below the route too
    assert PatStore(w.db).list(b.aid) == []
    with w.db.account(b.aid) as c:
        assert c.execute(text("SELECT count(*) FROM mcp_tokens")).scalar() == 0
    assert a.c.get("/v1/mcp-tokens").json()[0]["revoked"] is False


# ---------------------------------------------------------------- live role
def test_pat_scopes_follow_the_live_role(w):
    a, b = person(w), person(w)
    w.acc.accept_invite(b.aid, w.acc.invite(a.tenant, a.aid, b.me["account"]["email"], "admin"))
    pid = project(a)
    t = issue(b, "b-in-a", **{"x-tenant-id": a.tenant})                            # pinned to A's org
    assert t["tenant_id"] == a.tenant
    h = bearer(t["token"])
    assert tools(w, h) >= ACTIONS
    assert {i["project_id"] for i in ok(w, h, "repos_affected")["items"]} == {pid}

    def set_role(role):
        with w.db.tenant(a.tenant) as c:
            c.execute(text("UPDATE memberships SET role = :r WHERE tenant_id = :t AND account_id = :a"),
                      {"r": role, "t": a.tenant, "a": b.aid})

    set_role("viewer")                                                             # same token, no reissue
    names = tools(w, h)
    assert not (names & ACTIONS) and "repos_affected" in names
    r = rpc(w.mcp, h, "tools/call", {"name": "fix_submit", "arguments": {"project_id": pid, "idempotency_key": uuid.uuid4().hex}})
    assert r.status_code == 403 and usage(w, b.aid).reserved == 0
    set_role("member")
    assert "fix_submit" in tools(w, h) and "pr_open" not in tools(w, h)
    set_role("admin")
    assert tools(w, h) >= ACTIONS
    with w.db.tenant(a.tenant) as c:                                               # removed from the org
        c.execute(text("DELETE FROM memberships WHERE tenant_id = :t AND account_id = :a"), {"t": a.tenant, "a": b.aid})
    r = rpc(w.mcp, h, "tools/list")
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope"


# ---------------------------------------------------------------- last_used_at
def test_last_used_at_updates_on_use_and_is_best_effort(w, monkeypatch):
    a = person(w)
    t = issue(a)
    h = bearer(t["token"])
    assert row(w, a.aid, t["id"]).last_used_at is None
    assert rpc(w.mcp, h, "ping").status_code == 200
    first = row(w, a.aid, t["id"]).last_used_at
    assert first is not None
    assert a.c.get("/v1/mcp-tokens").json()[0]["last_used_at"] == first.isoformat()
    assert rpc(w.mcp, h, "ping").status_code == 200
    assert row(w, a.aid, t["id"]).last_used_at == first                            # throttled: not every request
    with w.db.account(a.aid) as c:
        c.execute(text("UPDATE mcp_tokens SET last_used_at = now() - interval '2 days' WHERE id = :i"), {"i": t["id"]})
    assert rpc(w.mcp, h, "ping").status_code == 200
    assert row(w, a.aid, t["id"]).last_used_at > first                             # bumped again after the window

    def boom(self, ref): raise RuntimeError("db down")
    monkeypatch.setattr(PatStore, "touch", boom)
    assert rpc(w.mcp, h, "tools/list").status_code == 200                          # a failed bump never fails a call


# ---------------------------------------------------------------- the secret never leaks
def test_raw_secret_never_in_logs_audit_or_storage(w, pg_urls, caplog):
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
    assert rpc(w.mcp, h, "tools/list").status_code == 401                          # failed use is logged too
    secret_part = raw[len(PREFIX):]
    assert caplog.records and not [r for r in caplog.records if secret_part in r.getMessage() or secret_part in str(r.args)]
    assert secret_part not in caplog.text
    e = create_engine(pg_urls[0])                                                  # owner: sees every row, no RLS
    try:
        with e.connect() as c:
            audit = c.execute(text("SELECT actor || ' ' || action || ' ' || coalesce(resource,'') || ' ' || detail::text "
                                   "FROM audit_log")).scalars().all()
            stored = c.execute(text("SELECT row_to_json(t)::text FROM mcp_tokens t")).scalars().all()
    finally:
        e.dispose()
    assert not [x for x in audit if secret_part in x]
    assert not [x for x in stored if secret_part in x]
    mine = [x for x in audit if t["id"] in x]
    assert any("mcp_token.create" in x and "leak-check" in x for x in mine)
    assert any("mcp_token.revoke" in x for x in mine)


# ---------------------------------------------------------------- JWT paths unaffected
def test_jwt_tokens_never_touch_the_pat_store(w, monkeypatch):
    a = person(w)
    seen = []
    real = PatStore.lookup
    monkeypatch.setattr(PatStore, "lookup", lambda self, raw: seen.append(raw) or real(self, raw))
    assert tools(w, tok(w, a)) == set(TOOLS)
    assert rpc(w.mcp, {"Authorization": "Bearer not.a.jwt"}, "tools/list").status_code == 401
    assert seen == []


# ---------------------------------------------------------------- dashboard
def test_dashboard_has_the_mcp_tokens_section(w):
    a = person(w)
    shell = a.c.get("/app")
    assert shell.status_code == 200 and "MCP access tokens" in shell.text and "/v1/mcp-tokens" in shell.text
    assert "Copy this token now" in shell.text and "innerHTML" not in shell.text
