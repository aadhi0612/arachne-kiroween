"""The Lambda packaging, end to end without AWS: `remediation.lambda_entry` is imported fresh under a deploy-shaped env
(in-memory store, file secret store, browser login configured), exactly as the Lambda runtime imports it, and its
Mangum `handler` is invoked with synthetic API Gateway HTTP API (payload 2.0) events. Real routes answer: the public
page, an authenticated /v1/usage call with a session cookie, the MCP server under /mcp. The worker entrypoint
(`remediation.lambda_worker`) is invoked the same way."""
from __future__ import annotations

import base64
import importlib
import json
import logging
import sys
from types import SimpleNamespace

import pytest

from remediation.store.scopes import PersonScope, PreAuthScope

SITE = "https://arachne.example.test"
ORIGIN = "origin-secret-value"
ISS = "https://idp.example.test"


class Ctx:
    def __init__(self, remaining_ms=900_000):
        self.remaining_ms = remaining_ms
        self.aws_request_id = "req-1"
        self.function_name = "arachne-mvp-api"

    def get_remaining_time_in_millis(self):
        return self.remaining_ms


def event(method, path, *, headers=None, cookies=None, body=None, query="", origin=ORIGIN):
    h = {"host": "abc123.execute-api.us-east-1.amazonaws.com", "user-agent": "test", **(headers or {})}
    if origin is not None:
        h["x-origin-verify"] = origin
    e = {"version": "2.0", "routeKey": "$default", "rawPath": path, "rawQueryString": query, "headers": h,
         "requestContext": {"accountId": "123456789012", "apiId": "abc123",
                            "domainName": "abc123.execute-api.us-east-1.amazonaws.com", "domainPrefix": "abc123",
                            "http": {"method": method, "path": path, "protocol": "HTTP/1.1",
                                     "sourceIp": "130.176.0.10", "userAgent": "test"},
                            "requestId": "rid", "routeKey": "$default", "stage": "$default",
                            "time": "14/Nov/2026:00:00:00 +0000", "timeEpoch": 0},
         "isBase64Encoded": False}
    if cookies:
        e["cookies"] = cookies
    if body is not None:
        e["body"] = body if isinstance(body, str) else json.dumps(body)
        h["content-type"] = "application/json"
    return e


def text(resp):
    b = resp.get("body") or ""
    return base64.b64decode(b).decode() if resp.get("isBase64Encoded") else b


def _fresh(name):
    sys.modules.pop(name, None)
    return importlib.import_module(name)


@pytest.fixture
def deploy_env(tmp_path, monkeypatch):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for name, value in {"arachne-mvp/account_identity_salt": "s" * 48, "arachne-mvp/session_state_key": "k" * 48,
                        "arachne-mvp/oidc_client_secret": "client-secret", "arachne-mvp/origin_verify": ORIGIN}.items():
        (secrets / name.replace("/", "__")).write_text(value)
    env = {"PROFILE": "test", "REMEDIATION_STORE": "memory", "SECRET_PROVIDER": "file", "SECRETS_DIR": str(secrets),
           "ACCOUNT_SALT_SECRET": "arachne-mvp/account_identity_salt",
           "SESSION_STATE_KEY_SECRET": "arachne-mvp/session_state_key",
           "OIDC_CLIENT_SECRET_NAME": "arachne-mvp/oidc_client_secret",
           "ORIGIN_VERIFY_SECRET_NAME": "arachne-mvp/origin_verify",
           "PUBLIC_URL": SITE, "MCP_PUBLIC_URL": SITE + "/mcp", "MCP_AUDIENCE": SITE + "/mcp",
           "MCP_RESOURCE_SCOPE": SITE + "/mcp/invoke", "OAUTH_AUDIENCE": SITE,
           "OIDC_ISSUER": ISS, "OIDC_JWKS_URI": ISS + "/jwks", "OIDC_CLIENT_ID": "web-client",
           "OIDC_AUTHORIZE_URL": ISS + "/authorize", "OIDC_TOKEN_URL": ISS + "/token",
           "OIDC_USERINFO_URL": ISS + "/userinfo", "WORKSPACE_ROOT": str(tmp_path / "work"),
           "LOCAL_SCM_DIR": str(tmp_path / "scm"), "AWS_LAMBDA_LOG_STREAM_NAME": "2026/11/14/[$LATEST]abc"}
    (tmp_path / "work").mkdir()
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    yield env
    root.handlers[:] = saved[0]          # bootstrap's setup_logging replaced the root handlers
    root.setLevel(saved[1])
    for name in ("remediation.lambda_entry", "remediation.lambda_worker"):
        sys.modules.pop(name, None)


@pytest.fixture
def lam(deploy_env, monkeypatch):
    from remediation import bootstrap
    calls = []
    real = bootstrap.build_service

    def counted(env=None):
        calls.append(1)
        return real() if env is None else real(env)
    monkeypatch.setattr(bootstrap, "build_service", counted)
    mod = _fresh("remediation.lambda_entry")
    store = mod.app.api.state.store
    # deploy step, as `python -m remediation seed-plans` does it against the real tables
    from remediation.store.item.billing import PLANS
    from remediation.store.scopes import SystemScope
    store.bind(SystemScope("seed")).plans.seed_plans(PLANS)
    return SimpleNamespace(mod=mod, builds=calls, store=store)


def call(lam, e):
    return lam.mod.handler(e, Ctx())


def signed_in(lam):
    acct = lam.store.bind(PreAuthScope()).accounts.sign_in(ISS, "sub-1", "dev@example.test", True, "Dev")
    raw, _csrf = lam.store.bind(PersonScope(acct.id)).sessions.create(acct.id)
    return acct, raw


def test_public_page_through_the_handler(lam):
    r = call(lam, event("GET", "/"))
    assert r["statusCode"] == 200
    assert "text/html" in r["headers"]["content-type"]
    assert "<title>Arachne" in text(r)
    assert r["headers"]["x-content-type-options"] == "nosniff"


def test_authenticated_usage_with_a_session_cookie(lam):
    acct, raw = signed_in(lam)
    r = call(lam, event("GET", "/v1/usage", cookies=[f"__Host-sid={raw}"]))
    assert r["statusCode"] == 200, text(r)
    body = json.loads(text(r))
    assert isinstance(body, dict) and body          # the person's real ledger status
    anon = call(lam, event("GET", "/v1/usage"))
    assert anon["statusCode"] == 401


def test_auth_me_sets_csrf_and_post_without_it_is_refused(lam):
    _, raw = signed_in(lam)
    me = call(lam, event("GET", "/auth/me", cookies=[f"__Host-sid={raw}"]))
    assert me["statusCode"] == 200, text(me)
    assert me["headers"].get("x-csrf-token")
    r = call(lam, event("POST", "/v1/usage/requests", cookies=[f"__Host-sid={raw}"], body={"message": "more"}))
    assert r["statusCode"] == 403                                         # session cookie but no CSRF token


def test_bootstrap_runs_once_at_import_not_per_request(lam):
    app = lam.mod.app
    for _ in range(3):
        assert call(lam, event("GET", "/healthz"))["statusCode"] == 200
    assert len(lam.builds) == 1 and lam.mod.app is app


@pytest.mark.parametrize("origin", [None, "wrong", ""])
def test_requests_that_bypass_cloudfront_are_refused(lam, origin):
    r = call(lam, event("GET", "/healthz", origin=origin))
    assert r["statusCode"] == 403
    assert json.loads(text(r)) == {"error": "forbidden"}


def test_mcp_is_served_under_mcp_with_its_own_metadata(lam):
    r = call(lam, event("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "ping"}))
    assert r["statusCode"] == 401
    assert f'resource_metadata="{SITE}/mcp/.well-known/oauth-protected-resource"' in r["headers"]["www-authenticate"]
    for path in ("/mcp/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        m = call(lam, event("GET", path))
        assert m["statusCode"] == 200, path
        assert json.loads(text(m))["resource"] == SITE + "/mcp"
        assert any(s.startswith("mcp:") for s in json.loads(text(m))["scopes_supported"])
    w = json.loads(text(call(lam, event("GET", "/.well-known/oauth-protected-resource"))))
    assert w["resource"] == SITE                                           # the Workbench's own, untouched
    assert call(lam, event("GET", "/mcp/healthz"))["statusCode"] == 200
    assert call(lam, event("POST", "/mcp/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "ping"}))["statusCode"] == 401


def test_mcp_tool_call_with_a_personal_access_token(lam):
    from remediation.bootstrap import build_pats
    acct, _ = signed_in(lam)
    tenant = lam.store.bind(PersonScope(acct.id)).sessions.principal(acct.id, None).tenant
    raw, _ = build_pats(lam.store).create(acct.id, tenant, "laptop")
    r = call(lam, event("POST", "/mcp", headers={"authorization": f"Bearer {raw}"},
                        body={"jsonrpc": "2.0", "id": 7, "method": "tools/list"}))
    assert r["statusCode"] == 200, text(r)
    assert "advisories_latest" in {t["name"] for t in json.loads(text(r))["result"]["tools"]}


def _echo_handler(secret):
    """Mangum over a Router whose two apps just report the scope they were given."""
    from mangum import Mangum
    from remediation.lambda_entry import Router

    def echo(which):
        async def app(scope, receive, send):
            body = json.dumps({"app": which, "path": scope["path"], "client": list(scope["client"] or []),
                               "headers": sorted(k.decode() for k, _ in scope["headers"])}).encode()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
        return app
    h = Mangum(Router(echo("api"), echo("mcp"), secret), lifespan="off")
    return lambda e: json.loads(text(h(e, Ctx())))


def test_client_ip_comes_from_the_cloudfront_viewer_header_only_when_verified(deploy_env):
    _fresh("remediation.lambda_entry")
    h = _echo_handler(ORIGIN)
    seen = h(event("GET", "/auth/login", headers={"x-viewer-ip": "203.0.113.7"}))
    assert seen["app"] == "api" and seen["client"][0] == "203.0.113.7"
    assert "x-origin-verify" not in seen["headers"]                       # the secret never reaches the apps
    v6 = h(event("GET", "/x", headers={"x-viewer-ip": "2001:db8::5"}))
    assert v6["client"][0] == "2001:db8::5"
    junk = h(event("GET", "/x", headers={"x-viewer-ip": "not-an-ip"}))
    assert junk["client"][0] == "130.176.0.10"                            # falls back to API Gateway's sourceIp
    assert h(event("GET", "/mcp"))["path"] == "/mcp"
    assert h(event("GET", "/mcp/healthz")) == {**h(event("GET", "/mcp/healthz")), "app": "mcp", "path": "/healthz"}
    assert h(event("GET", "/mcpx"))["app"] == "api"
    # no secret configured (local runs): the viewer header is NOT trusted, API Gateway's address stands
    open_ = _echo_handler(None)
    assert open_(event("GET", "/x", origin=None, headers={"x-viewer-ip": "203.0.113.7"}))["client"][0] == "130.176.0.10"


def test_prod_refuses_to_start_without_the_origin_secret(deploy_env, monkeypatch):
    from remediation.billing import ConfigError
    monkeypatch.setenv("PROFILE", "prod")
    monkeypatch.delenv("ORIGIN_VERIFY_SECRET_NAME")
    with pytest.raises(ConfigError, match="ORIGIN_VERIFY_SECRET_NAME"):
        _fresh("remediation.lambda_entry")


def test_worker_entrypoint_runs_one_discrete_pass(deploy_env, monkeypatch):
    """The worker Lambda reaps and dispatches to CodeBuild; it never runs a job (tests/test_codebuild_dispatch.py)."""
    monkeypatch.setenv("FIX_JOB_PROJECT", "arachne-mvp-fix-job")
    mod = _fresh("remediation.lambda_worker")
    reaps = []
    monkeypatch.setattr(mod.dispatcher.svc, "reap_usage", lambda *a, **k: reaps.append(1) or 0)
    assert mod.handler({}, Ctx()) == {"jobs_dispatched": 0}     # empty queue: reapers still ran, nothing claimed
    assert mod.handler({"max_jobs": 5}, Ctx()) == {"jobs_dispatched": 0}
    assert len(reaps) == 2                                       # usage reap (+ billing sweep) on every invocation
    sent = []
    monkeypatch.setattr(mod.dispatcher, "dispatch_one", lambda: sent.append(1) or "dispatched")
    assert mod.handler({"max_jobs": 3}, Ctx()) == {"jobs_dispatched": 3}
    assert mod.handler({"max_jobs": 3}, Ctx(remaining_ms=1_000)) == {"jobs_dispatched": 0}   # no time left


@pytest.mark.needs_docker
def test_the_shipped_prod_env_boots_on_dynamodb(deploy_env, dynamodb_local, monkeypatch):
    """lambda.tf's env (PROFILE=prod, REMEDIATION_STORE=dynamodb, mock LLM, local SCM, payments off) against DynamoDB
    Local: the module imports (no prod-only startup refusal) and real routes answer. Only the secret provider differs
    (file instead of Secrets Manager)."""
    env = dynamodb_local.new_env()
    try:
        for k, v in {"PROFILE": "prod", "REMEDIATION_STORE": "dynamodb", "ARACHNE_ENV": env,
                     "DYNAMO_ENDPOINT_URL": dynamodb_local.endpoint, "AWS_REGION": "us-east-1",
                     "AWS_ACCESS_KEY_ID": "local", "AWS_SECRET_ACCESS_KEY": "local", "LLM_PROVIDER": "mock",
                     "SCM": "local", "BILLING_PROVIDER": "none"}.items():
            monkeypatch.setenv(k, v)
        mod = _fresh("remediation.lambda_entry")
        store = mod.app.api.state.store
        from remediation.store.item.billing import PLANS
        from remediation.store.scopes import SystemScope
        store.bind(SystemScope("seed")).plans.seed_plans(PLANS)
        lam = SimpleNamespace(mod=mod, store=store)
        assert call(lam, event("GET", "/"))["statusCode"] == 200
        _, raw = signed_in(lam)
        r = call(lam, event("GET", "/v1/usage", cookies=[f"__Host-sid={raw}"]))
        assert r["statusCode"] == 200, text(r)
        assert call(lam, event("POST", "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "ping"}))["statusCode"] == 401
        assert call(lam, event("GET", "/healthz", origin=None))["statusCode"] == 403
    finally:
        dynamodb_local.drop_env(env)
