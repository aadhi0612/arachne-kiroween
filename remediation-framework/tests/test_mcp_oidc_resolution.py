# ruff: noqa: F811  (the `w` fixture is imported from test_metering_flow and used as a parameter)
"""MCP with plain OIDC tokens (Cognito-shaped: sub + email, no account_id / tenant_id claims).

Such a token is resolved exactly like a web login (AccountStore.sign_in with the issuer as provider) to the person's
personal organisation, then goes through the unchanged membership / scope / metering / rate-limit path.
"""
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from remediation import devidp
from remediation.accounts.sessions import SessionStore
from remediation.api.auth_routes import RateLimiter
from remediation.auth import TokenValidator
from remediation.mcp.server import create_app as create_mcp
from test_mcp_server import ALL, READ, Clock, call, ok, rpc, tok
from test_metering_flow import ISS, MCPR, person, project, usage, w  # noqa: F401  (w is a fixture)
from test_sessions_api import CLIENT


def mcp_client(w, **kw):
    v = TokenValidator(ISS, MCPR, jwks=w.idp.jwks(), require_tenant=False)
    return TestClient(create_mcp(w.svc, v, MCPR, accounts=w.acc, **kw), raise_server_exceptions=False)


@pytest.fixture()
def oc(w):
    return mcp_client(w)


def oidc_tok(idp, sub, email, scopes=ALL, verified=True, aud=MCPR, name="Cog", **extra):
    """A Cognito-style token: identity claims only, no tenant_id / account_id."""
    now = int(time.time())
    claims = {"iss": idp.issuer, "sub": sub, "aud": aud, "iat": now, "exp": now + 300, "email": email,
              "email_verified": verified, "name": name, "scope": " ".join(scopes), **extra}
    return {"Authorization": "Bearer " + idp._sign(claims)}


def new_email(): return f"cog-{uuid.uuid4().hex[:10]}@example.com"


def by_identity(w, sub):
    with w.db.system() as c:
        r = c.execute(text("SELECT account_by_identity(:p, :s)"), {"p": ISS, "s": sub}).scalar()
    return str(r) if r else None


def by_email(w, email):
    with w.db.system() as c:
        r = c.execute(text("SELECT account_by_email(:e)"), {"e": email}).scalar()
    return str(r) if r else None


# ---------------------------------------------------------------- 1. only trusted, fully verified tokens resolve
@pytest.mark.parametrize("case", ["wrong_issuer", "attacker_key", "web_client_audience", "expired"])
def test_untrusted_or_invalid_tokens_never_reach_account_resolution(w, oc, monkeypatch, case):
    calls = []
    real = w.acc.sign_in
    monkeypatch.setattr(w.acc, "sign_in", lambda *a, **k: calls.append(a) or real(*a, **k))
    email, sub = new_email(), "cog-" + uuid.uuid4().hex
    h = {"wrong_issuer": lambda: oidc_tok(devidp.DevIdP("https://evil"), sub, email),
         "attacker_key": lambda: oidc_tok(devidp.DevIdP(ISS), sub, email),          # right iss, wrong key
         "web_client_audience": lambda: oidc_tok(w.idp, sub, email, aud=CLIENT),    # the web login's ID token
         "expired": lambda: {"Authorization": "Bearer " + w.idp._sign({
             "iss": ISS, "sub": sub, "aud": MCPR, "exp": int(time.time()) - 3600, "email": email, "email_verified": True})},
         }[case]()
    for method in ("initialize", "tools/list"):
        assert rpc(oc, h, method).status_code == 401, case
    assert calls == [] and by_email(w, email) is None and by_identity(w, sub) is None


def test_unverified_email_cannot_create_or_take_over_an_account(w, oc):
    a = person(w)
    sub = "cog-" + uuid.uuid4().hex
    r = rpc(oc, oidc_tok(w.idp, sub, a.me["account"]["email"], verified=False), "tools/list")
    assert r.status_code == 401 and "not verified" in r.json()["detail"]
    assert by_identity(w, sub) is None                                   # not linked to A
    r = rpc(oc, oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, new_email(), verified=False), "tools/list")
    assert r.status_code == 401


def test_partial_claims_are_refused_as_before(w, oc):
    a = person(w)
    assert rpc(oc, tok(w, a, account=False), "tools/list").status_code == 401           # tenant, no account
    no_tenant = {"Authorization": "Bearer " + w.idp._sign({"iss": ISS, "sub": "u", "aud": MCPR, "exp": int(time.time()) + 300,
                                                          "scope": " ".join(ALL), "account_id": a.aid})}
    assert rpc(oc, no_tenant, "tools/list").status_code == 403                          # account, no tenant
    no_email = {"Authorization": "Bearer " + w.idp._sign({"iss": ISS, "sub": "u2", "aud": MCPR,
                                                         "exp": int(time.time()) + 300, "scope": " ".join(ALL)})}
    assert rpc(oc, no_email, "tools/list").status_code == 401                           # nothing to resolve with


def test_without_an_account_store_claimless_tokens_are_refused(w):
    c = TestClient(create_mcp(w.svc, TokenValidator(ISS, MCPR, jwks=w.idp.jwks(), require_tenant=False), MCPR),
                   raise_server_exceptions=False)
    email = new_email()
    assert rpc(c, oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, email), "tools/list").status_code == 401
    assert by_email(w, email) is None


# ---------------------------------------------------------------- 2. first call self-signs-up, later calls reuse it
def test_first_call_provisions_an_account_and_the_same_sub_resolves_to_it_again(w, oc):
    email, sub = new_email(), "cog-" + uuid.uuid4().hex
    assert by_email(w, email) is None
    h = oidc_tok(w.idp, sub, email)
    assert {t["name"] for t in rpc(oc, h, "tools/list").json()["result"]["tools"]} >= {"fix_submit", "pr_open"}  # owner
    aid = by_identity(w, sub)
    assert aid and by_email(w, email) == aid
    ms =SessionStore(w.db).memberships(aid)
    assert len(ms) == 1 and ms[0]["role"] == "owner"                                     # personal org only
    assert ok(w, h, "advisories_latest", client=oc, limit=1)["items"]
    assert rpc(oc, oidc_tok(w.idp, sub, email), "tools/list").status_code == 200        # a fresh token, same sub
    assert by_identity(w, sub) == aid and by_email(w, email) == aid
    assert SessionStore(w.db).memberships(aid) == ms                                     # nothing new was created


# ---------------------------------------------------------------- 4. web user first, then MCP: same account
def test_existing_web_account_is_linked_by_verified_email_and_sees_its_own_org(w, oc):
    a = person(w)
    pa = project(a)
    sub = "cog-" + uuid.uuid4().hex                                       # a different sub than the web login used
    h = oidc_tok(w.idp, sub, a.me["account"]["email"].upper())
    listed = ok(w, h, "repos_affected", client=oc)
    assert {i["project_id"] for i in listed["items"]} == {pa}             # A's personal org
    assert by_identity(w, sub) == a.aid


# ---------------------------------------------------------------- 3. downstream is the unchanged path
def test_resolved_tokens_are_metered_scoped_and_isolated(w, oc):
    a, b = person(w), person(w)
    pa, pb = project(a), project(b)
    h = oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, a.me["account"]["email"])
    for n in range(1, 4):
        assert ok(w, h, "fix_submit", client=oc, project_id=pa, idempotency_key=uuid.uuid4().hex)["usage"]["reserved"] == n
    is_err, body = call(w, h, "fix_submit", client=oc, project_id=pa, idempotency_key=uuid.uuid4().hex)
    assert is_err and body["error"] == "quota_exhausted" and usage(w, a.aid).reserved == 3
    before_b = usage(w, b.aid)
    nf = (True, {"error": "not_found"})
    assert call(w, h, "repos_affected", client=oc, project_id=pb) == nf
    assert call(w, h, "fix_submit", client=oc, project_id=pb, idempotency_key=uuid.uuid4().hex) == nf
    assert usage(w, b.aid) == before_b
    # token scopes still apply: a read-only token cannot submit, whatever the org role
    hr = oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, new_email(), scopes=READ)
    assert "fix_submit" not in {t["name"] for t in rpc(oc, hr, "tools/list").json()["result"]["tools"]}
    r = rpc(oc, hr, "tools/call", {"name": "fix_submit", "arguments": {"project_id": pa, "idempotency_key": "k" * 8}})
    assert r.status_code == 403


def test_resolved_and_claim_tokens_of_one_person_share_a_rate_limit_bucket(w):
    clk = Clock()
    c = mcp_client(w, limiter=RateLimiter(rate=2, per=60, clock=clk))
    a = person(w)
    hc = oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, a.me["account"]["email"])
    assert not call(w, hc, "advisories_latest", client=c)[0]
    assert not call(w, tok(w, a), "advisories_latest", client=c)[0]      # devidp/claims path: same person
    is_err, body = call(w, hc, "advisories_latest", client=c)
    assert is_err and body["error"] == "rate_limited"


def test_after_account_deletion_a_token_signs_up_fresh_like_the_web_login(w, oc):
    a = person(w)
    sub = "cog-" + uuid.uuid4().hex
    h = oidc_tok(w.idp, sub, a.me["account"]["email"])
    assert rpc(oc, h, "tools/list").status_code == 200
    w.acc.delete_account(a.aid)
    r = rpc(oc, h, "tools/list")                                          # self-signup again, like the web login
    assert r.status_code == 200
    assert by_identity(w, sub) not in (None, a.aid)
