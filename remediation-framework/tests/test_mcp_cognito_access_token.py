# ruff: noqa: F811  (the `w` fixture is imported from test_metering_flow and used as a parameter)
"""MCP with Cognito-shaped ACCESS tokens: no `aud`, no `email`, `scope` carries the MCP resource-server scope.

The validator admits them by scope (config-driven `audience_scope`), after signature/issuer/expiry; the server fetches
the email from an injected UserInfo fetcher (never the network here) and then resolves exactly like the sub+email path.
"""
import time
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

from remediation import devidp
from remediation.auth import AuthError, TokenValidator
from remediation.mcp.server import create_app as create_mcp
from test_mcp_oidc_resolution import by_email, by_identity, new_email, oidc_tok
from test_mcp_server import ALL, call, ok, rpc, tok
from test_metering_flow import ISS, MCPR, person, project, usage, w  # noqa: F401  (w is a fixture)

RS = MCPR + "/invoke"                    # what Cognito puts in `scope`: "<resource server identifier>/<scope name>"


class FakeUserInfo:
    """Injectable UserInfo fetcher: maps bearer -> response (or exception). Records every call."""
    def __init__(self): self.answers, self.calls = {}, []

    def __call__(self, token):
        self.calls.append(token)
        a = self.answers.get(token, RuntimeError("no answer configured"))
        if isinstance(a, BaseException): raise a
        return a


def validator(w, scope=RS):
    return TokenValidator(ISS, MCPR, jwks=w.idp.jwks(), require_tenant=False, audience_scope=scope, audience_scope_grants=ALL)


def client(w, ui, **kw):
    return TestClient(create_mcp(w.svc, validator(w), MCPR, accounts=w.acc, userinfo=ui, **kw), raise_server_exceptions=False)


@pytest.fixture()
def ui(): return FakeUserInfo()


def access_tok(idp, sub, scope=f"openid email {RS}", ttl=300, **extra):
    """Cognito access-token shape: client_id + scope + token_use, no aud, no email."""
    now = int(time.time())
    claims = {"iss": idp.issuer, "sub": sub, "client_id": "mcp-native", "token_use": "access", "scope": scope,
              "iat": now, "exp": now + ttl, **extra}
    return idp._sign(claims)


def bearer(t): return {"Authorization": "Bearer " + t}


def spy_sign_in(w, monkeypatch):
    calls, real = [], w.acc.sign_in
    monkeypatch.setattr(w.acc, "sign_in", lambda *a, **k: calls.append(a) or real(*a, **k))
    return calls


# ---------------------------------------------------------------- (a) resolves via UserInfo, same downstream path
def test_access_token_resolves_via_userinfo_and_behaves_like_the_email_path(w, ui):
    a = person(w)
    pa = project(a)
    email, sub = a.me["account"]["email"], "cog-" + uuid.uuid4().hex
    t = access_tok(w.idp, sub)
    ui.answers[t] = {"sub": sub, "email": email, "email_verified": "true", "username": sub}   # Cognito: string bool
    c = client(w, ui)
    tools = {x["name"] for x in rpc(c, bearer(t), "tools/list").json()["result"]["tools"]}
    assert tools >= {"advisories_latest", "repos_affected", "fix_submit", "pr_open"}           # owner of personal org
    assert {i["project_id"] for i in ok(w, bearer(t), "repos_affected", client=c)["items"]} == {pa}
    assert by_identity(w, sub) == a.aid                                                        # linked by verified email
    assert ok(w, bearer(t), "fix_submit", client=c, project_id=pa, idempotency_key=uuid.uuid4().hex)["usage"]["reserved"] == 1
    assert usage(w, a.aid).reserved == 1
    assert set(ui.calls) == {t}                                                                # bearer only, per request


def test_access_token_first_call_self_signs_up(w, ui):
    email, sub = new_email(), "cog-" + uuid.uuid4().hex
    t = access_tok(w.idp, sub)
    ui.answers[t] = {"sub": sub, "email": email, "email_verified": True}
    assert rpc(client(w, ui), bearer(t), "initialize").status_code == 200
    assert by_identity(w, sub) == by_email(w, email) is not None


# ---------------------------------------------------------------- (b) issuer / signature before the scope path
@pytest.mark.parametrize("case", ["wrong_issuer", "attacker_key", "expired", "alg_none"])
def test_right_scope_from_untrusted_issuer_or_bad_token_is_rejected(w, ui, monkeypatch, case):
    calls = spy_sign_in(w, monkeypatch)
    sub = "cog-" + uuid.uuid4().hex
    t = {"wrong_issuer": lambda: access_tok(devidp.DevIdP("https://evil"), sub),
         "attacker_key": lambda: access_tok(devidp.DevIdP(ISS), sub),
         "expired": lambda: access_tok(w.idp, sub, ttl=-3600),
         "alg_none": lambda: __import__("jwt").encode({"iss": ISS, "sub": sub, "scope": RS, "exp": int(time.time()) + 300},
                                                      None, algorithm="none"),
         }[case]()
    ui.answers[t] = {"sub": sub, "email": new_email(), "email_verified": True}
    assert rpc(client(w, ui), bearer(t), "tools/list").status_code == 401, case
    assert ui.calls == [] and calls == [] and by_identity(w, sub) is None


def test_wrong_aud_never_falls_through_to_the_scope_path(w, ui):
    sub = "cog-" + uuid.uuid4().hex
    t = access_tok(w.idp, sub, aud="web-client-id")
    ui.answers[t] = {"sub": sub, "email": new_email(), "email_verified": True}
    r = rpc(client(w, ui), bearer(t), "tools/list")
    assert r.status_code == 401 and "audience" in r.json()["detail"] and ui.calls == []


# ---------------------------------------------------------------- (c) the scope is enforced
@pytest.mark.parametrize("scope", ["openid email", "", f"openid {MCPR}/other", "invoke", f"{RS}x", "https://evil/mcp/invoke"])
def test_missing_resource_scope_is_rejected(w, ui, scope):
    sub = "cog-" + uuid.uuid4().hex
    t = access_tok(w.idp, sub, scope=scope)
    ui.answers[t] = {"sub": sub, "email": new_email(), "email_verified": True}
    r = rpc(client(w, ui), bearer(t), "tools/list")
    assert r.status_code == 401 and ui.calls == [] and by_identity(w, sub) is None


def test_scope_path_is_off_unless_configured(w):
    v = TokenValidator(ISS, MCPR, jwks=w.idp.jwks(), require_tenant=False)        # default: literal aud only
    with pytest.raises(AuthError):
        v.validate(access_tok(w.idp, "cog-x"))
    # and the configured scope string is the setting, not a hardcoded name
    assert validator(w, scope="urn:other/use").validate(access_tok(w.idp, "cog-x", scope="urn:other/use")).sub == "cog-x"
    with pytest.raises(AuthError):
        validator(w, scope="urn:other/use").validate(access_tok(w.idp, "cog-x"))


# ---------------------------------------------------------------- (d) UserInfo failures fail closed
def _401(): return httpx.HTTPStatusError("401", request=httpx.Request("GET", "https://x/oauth2/userInfo"),
                                         response=httpx.Response(401))


@pytest.mark.parametrize("answer", [
    httpx.ConnectError("down"), _401(), ValueError("not json"),       # network, non-200, malformed body
    ["not", "a", "dict"], {}, {"sub": "SAME"}, {"sub": "SAME", "email": ""}, {"sub": "SAME", "email": 42},
    {"sub": "someone-else", "email": "x@example.com", "email_verified": True},                  # subject mismatch
    {"sub": "SAME", "email": "UNIQUE", "email_verified": False},                                # unverified
    {"sub": "SAME", "email": "UNIQUE"},                                                         # verification unknown
], ids=["network", "http401", "malformed", "list", "empty", "no_email", "blank_email", "int_email", "sub_mismatch",
        "unverified", "no_verified_claim"])
def test_userinfo_failure_fails_closed(w, ui, monkeypatch, answer):
    calls = spy_sign_in(w, monkeypatch)
    sub, email = "cog-" + uuid.uuid4().hex, new_email()
    t = access_tok(w.idp, sub)
    if isinstance(answer, dict):
        answer = {k: (sub if v == "SAME" else email if v == "UNIQUE" else v) for k, v in answer.items()}
    ui.answers[t] = answer
    r = rpc(client(w, ui), bearer(t), "tools/call", {"name": "advisories_latest", "arguments": {}})
    assert r.status_code == 401
    assert by_identity(w, sub) is None and by_email(w, email) is None
    if not (isinstance(answer, dict) and answer.get("sub") == sub and isinstance(answer.get("email"), str) and answer["email"]):
        assert calls == []                              # never even reached sign_in


def test_without_a_userinfo_fetcher_access_tokens_are_refused(w):
    sub = "cog-" + uuid.uuid4().hex
    c = TestClient(create_mcp(w.svc, validator(w), MCPR, accounts=w.acc), raise_server_exceptions=False)
    assert rpc(c, bearer(access_tok(w.idp, sub)), "tools/list").status_code == 401
    assert by_identity(w, sub) is None


# ---------------------------------------------------------------- (e) existing paths on the same configured server
def test_literal_aud_and_email_in_token_paths_are_unchanged_on_a_scope_enabled_server(w, ui):
    c = client(w, ui)
    a = person(w)
    assert not call(w, tok(w, a), "advisories_latest", client=c)[0]                   # devidp claims + literal aud
    assert rpc(c, oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, new_email()), "tools/list").status_code == 200  # 427975c
    assert ui.calls == []                                                             # email in token: no fetch
    assert rpc(c, oidc_tok(w.idp, "cog-" + uuid.uuid4().hex, new_email(), aud="web"), "tools/list").status_code == 401


def test_access_token_with_matching_aud_and_the_resource_scope_still_gets_the_tool_scopes(w, ui):
    """A client that follows the MCP spec sends `resource`, so Cognito adds aud == the MCP resource to the access token.
    The resource scope is the grant either way: the tool list must not come back empty."""
    a = person(w)
    email, sub = a.me["account"]["email"], "cog-" + uuid.uuid4().hex
    t = access_tok(w.idp, sub, aud=MCPR)
    ui.answers[t] = {"sub": sub, "email": email, "email_verified": "true", "username": sub}
    c = client(w, ui)
    tools = {x["name"] for x in rpc(c, bearer(t), "tools/list").json()["result"]["tools"]}
    assert tools >= {"advisories_latest", "repos_affected", "fix_submit", "pr_open"}
