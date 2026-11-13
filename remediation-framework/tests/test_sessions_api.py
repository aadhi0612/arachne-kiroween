"""Browser sessions: OIDC code flow + PKCE against the dev IdP, __Host-sid cookie, CSRF, logout, tenant/role scopes,
rate limiting. Real dev IdP app, bearer auth unchanged. The login, session and account side runs on every storage
backend (`env` is parametrised postgres | memory: BrowserAuth binds the store's ports); the data API (/api/projects,
/api/jobs) is still Service on Postgres until Task 39, so the cases that write through it stay Postgres-only."""
import base64, datetime as dt, hashlib, os, time, uuid
from urllib.parse import parse_qs, urlencode, urlparse, urlsplit

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from remediation import devidp
from remediation.accounts.sessions import SessionStore, hash_session_id
from remediation.accounts.store import AccountStore
from remediation.agents.llm import MockLLM
from remediation.api.app import create_app, SCOPES
from remediation.api.auth_routes import BrowserAuth, CallbackError, OIDCClient, RateLimiter
from remediation.auth import TokenValidator, ROLE_SCOPES
from remediation.queue import Queue
from remediation.registry import MirrorMetaClient
from remediation.scm.local import LocalSCM
from remediation.secrets import FileSecretProvider
from remediation.service import Service
from remediation.store.factory import open_store
from remediation.store.scopes import PreAuthScope, SystemScope
from conftest import KB
from store_contract import Acc, ItemHooks, PostgresHooks

ISS, API, CLIENT = "https://idp.test", "https://wb.test", "workbench"
CALLBACK = API + "/auth/callback"
SALT = b"test-salt"


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


@pytest.fixture()
def idp(monkeypatch):
    monkeypatch.setenv("DEV_IDP", "1")
    i = devidp.DevIdP(ISS)
    app = devidp.create_app(idp=i, client_secret="dev-secret", code_clients={CLIENT: [CALLBACK, "http://testserver/auth/callback"]})
    return i, TestClient(app, base_url=ISS)


def _build(db, store, mirror, idp, tmp_path, *, secure=True, base=API, clock=None, ports=None):
    i, idp_http = idp
    ports = ports or open_store("postgres", db=db, salt=SALT)
    svc = Service(db, Queue(db, backoff_base=0), store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"))
    oidc = OIDCClient(issuer=ISS, client_id=CLIENT, authorize_url=ISS + "/authorize", token_url=ISS + "/token",
                      redirect_uri=base + "/auth/callback", http=idp_http, jwks=i.jwks())
    clock = clock or Clock()
    browser = BrowserAuth(oidc=oidc, store=ports, state_key=os.urandom(32), cookie_secure=secure,
                          limiter=RateLimiter(clock=clock))
    app = create_app(svc, TokenValidator(ISS, API, jwks=i.jwks()), API, FileSecretProvider(tmp_path), browser_auth=browser,
                     store=ports)
    return TestClient(app, base_url=base, raise_server_exceptions=False), clock


class StoreClock:
    """The item store's clock: sessions expire by comparing with it."""
    def __init__(self): self.t = dt.datetime.now(dt.timezone.utc)
    def __call__(self): return self.t


@pytest.fixture(params=["postgres", "memory"])
def env(request, db, pg_urls, store, mirror, idp, tmp_path):
    if request.param == "postgres":
        ports = open_store("postgres", db=db, salt=SALT)
        hooks, sclock = PostgresHooks(db, pg_urls[0]), None
    else:
        sclock = StoreClock()
        ports = open_store("memory", salt=SALT, clock=sclock)
        hooks = ItemHooks("memory", ports)

    def expire_sessions(aid):
        if sclock is None: hooks.expire_sessions_db_side(aid)       # Postgres compares with SQL now()
        else: sclock.t += dt.timedelta(hours=9)                      # past the 8 h session lifetime

    def create_tenant(name):
        if request.param == "postgres": return db.create_tenant(name)
        return ports.bind(SystemScope("test")).tenants.create_tenant(name)

    api, clock = _build(db, store, mirror, idp, tmp_path, ports=ports)
    return dict(api=api, idp=idp[0], idp_http=idp[1], db=db, clock=clock, accounts=Acc(ports), ports=ports,
                hooks=hooks, expire_sessions=expire_sessions, create_tenant=create_tenant)


# the cases that write through the data API (Service on Postgres until Task 39) run on the Postgres backend only
postgres_only = pytest.mark.parametrize("env", ["postgres"], indirect=True)


def _email(): return f"u-{uuid.uuid4().hex[:10]}@example.com"


def start_login(env, email=None, verified="true", sub=None):
    """GET /auth/login, then let the dev IdP auto-approve; returns the callback URL (not yet visited)."""
    r = env["api"].get("/auth/login", follow_redirects=False)
    assert r.status_code == 302, r.text
    loc = r.headers["location"]
    assert loc.startswith(ISS + "/authorize?")
    q = parse_qs(urlparse(loc).query)
    assert q["code_challenge_method"] == ["S256"] and q["response_type"] == ["code"] and q["client_id"] == [CLIENT]
    hint = {"login_hint": sub or "dev-" + uuid.uuid4().hex[:8], "email": email or _email(), "email_verified": verified, "name": "Dev"}
    r = env["idp_http"].get(loc + "&" + urlencode(hint), follow_redirects=False)
    assert r.status_code == 302, r.text
    return r.headers["location"]


def callback(env, cb_url):
    parts = urlsplit(cb_url)
    return env["api"].get(f"{parts.path}?{parts.query}", follow_redirects=False)


def login(env, **kw):
    r = callback(env, start_login(env, **kw))
    assert r.status_code == 303 and r.headers["location"] == "/app", r.text
    me = env["api"].get("/auth/me")
    assert me.status_code == 200, me.text
    return me.json(), me.headers["x-csrf-token"]


def _set_cookie(r, name):
    return next(v for v in r.headers.get_list("set-cookie") if v.startswith(name + "="))


# ---------------- login

def test_full_login_sets_host_cookie_and_me_works(env):
    email = _email()
    r = callback(env, start_login(env, email=email))
    assert r.status_code == 303 and r.headers["location"] == "/app"
    sc = _set_cookie(r, "__Host-sid")
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attr.lower() in sc.lower(), sc
    assert "domain" not in sc.lower()
    raw = env["api"].cookies.get("__Host-sid")
    me = env["api"].get("/auth/me")
    aid = me.json()["account"]["id"]
    assert env["hooks"].session_stored(aid, hash_session_id(raw))       # only the hash is stored
    assert not env["hooks"].session_stored(aid, raw) and raw not in env["hooks"].session_text(aid)
    assert me.status_code == 200
    body = me.json()
    assert set(body) == {"account", "memberships", "usage"} and body["usage"] is None
    assert body["account"]["email"] == email and body["account"]["display_name"] == "Dev"
    acct = env["accounts"].get(body["account"]["id"])
    assert body["memberships"] == [{"tenant_id": acct.personal_tenant_id, "role": "owner"}]
    assert len(me.headers["x-csrf-token"]) >= 32
    # session principal works on the data API, in the personal tenant
    assert env["api"].get("/api/projects").status_code == 200


def test_login_state_cookie_attributes(env):
    r = env["api"].get("/auth/login", follow_redirects=False)
    sc = _set_cookie(r, "__Host-oidc")
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age="):
        assert attr.lower() in sc.lower(), sc


def test_tampered_state_is_400(env):
    cb = start_login(env)
    p = urlsplit(cb); q = parse_qs(p.query)
    q["state"] = [q["state"][0][:-2] + ("AA" if not q["state"][0].endswith("AA") else "BB")]
    r = env["api"].get(f"{p.path}?{urlencode({k: v[0] for k, v in q.items()})}", follow_redirects=False)
    assert r.status_code == 400
    assert "__Host-sid" not in env["api"].cookies


def test_callback_without_state_cookie_is_400(env):
    cb = start_login(env)
    env["api"].cookies.clear()
    assert callback(env, cb).status_code == 400


def test_tampered_state_cookie_is_400(env):
    cb = start_login(env)
    v = env["api"].cookies.get("__Host-oidc")
    env["api"].cookies.clear(); env["api"].cookies.set("__Host-oidc", v[:-4] + "AAAA")
    assert callback(env, cb).status_code == 400


def test_replayed_code_is_400(env):
    cb = start_login(env)
    state_cookie = env["api"].cookies.get("__Host-oidc")
    assert callback(env, cb).status_code == 303
    env["api"].cookies.clear(); env["api"].cookies.set("__Host-oidc", state_cookie)  # attacker replays everything
    assert callback(env, cb).status_code == 400
    assert "__Host-sid" not in env["api"].cookies


def test_unverified_email_is_refused(env):
    r = callback(env, start_login(env, verified="false"))
    assert r.status_code == 403
    assert "__Host-sid" not in env["api"].cookies


def test_idp_error_on_callback_is_400(env):
    env["api"].get("/auth/login", follow_redirects=False)
    assert env["api"].get("/auth/callback?error=access_denied&state=x", follow_redirects=False).status_code == 400


# ---------------- CSRF, logout, expiry

@postgres_only
def test_mutation_with_cookie_requires_csrf(env):
    _, csrf = login(env)
    body = {"name": "x", "repo": f"o/r-{uuid.uuid4().hex[:4]}"}
    assert env["api"].post("/api/projects", json=body).status_code == 403
    assert env["api"].post("/api/projects", json=body, headers={"x-csrf-token": "nope"}).status_code == 403
    assert env["api"].post("/api/projects", json=body, headers={"x-csrf-token": csrf}).status_code == 201
    assert any(p["repo"] == body["repo"] for p in env["api"].get("/api/projects").json())


def test_logout_revokes_server_side(env):
    _, csrf = login(env)
    raw = env["api"].cookies.get("__Host-sid")
    assert env["api"].post("/auth/logout").status_code == 403          # CSRF on logout too
    r = env["api"].post("/auth/logout", headers={"x-csrf-token": csrf})
    assert r.status_code == 204
    env["api"].cookies.set("__Host-sid", raw)                          # old cookie kept by an attacker
    assert env["api"].get("/auth/me").status_code == 401
    assert env["api"].get("/api/projects").status_code == 401
    assert env["ports"].bind(PreAuthScope()).sessions.lookup(raw) is None


def test_unknown_cookie_is_401(env):
    env["api"].cookies.set("__Host-sid", "forged")
    assert env["api"].get("/auth/me").status_code == 401
    r = env["api"].get("/api/projects")
    assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]


def test_expired_session_is_401(env):
    me, _ = login(env)
    env["expire_sessions"](me["account"]["id"])
    assert "__Host-sid" in env["api"].cookies
    assert env["api"].get("/auth/me").status_code == 401
    assert env["api"].get("/api/projects").status_code == 401


def test_deleted_account_session_is_401(env):
    me, _ = login(env)
    env["accounts"].delete_account(me["account"]["id"])
    assert env["api"].get("/auth/me").status_code == 401


# ---------------- tenancy and roles

@postgres_only
def test_x_tenant_id_and_role_scopes(env):
    owner_me, _ = login(env)
    oid = owner_me["account"]["id"]
    org = env["accounts"].create_org(oid, "Acme")
    # member in another person's org via invitation
    env["api"].cookies.clear()
    viewer_email = _email()
    viewer_me, csrf = login(env, email=viewer_email)
    tok = env["accounts"].invite(org, oid, viewer_email, "viewer")
    env["accounts"].accept_invite(viewer_me["account"]["id"], tok)
    me = env["api"].get("/auth/me").json()
    assert {"tenant_id": org, "role": "viewer"} in me["memberships"]
    h = {"x-tenant-id": org, "x-csrf-token": csrf}
    assert env["api"].get("/api/projects", headers=h).status_code == 200          # viewer: read
    assert env["api"].post("/api/projects", headers=h, json={"name": "x", "repo": "a/b"}).status_code == 403
    assert env["api"].post("/api/jobs", headers=h, json={"project_id": str(uuid.uuid4()), "idempotency_key": "k"}).status_code == 403
    env["accounts"].set_role(org, oid, viewer_me["account"]["id"], "member")
    assert env["api"].post("/api/jobs", headers=h, json={"project_id": str(uuid.uuid4()), "idempotency_key": "k"}).status_code == 404  # member may submit
    assert env["api"].post("/api/projects", headers=h, json={"name": "x", "repo": "a/b"}).status_code == 403
    # personal tenant is still the default and owner there has write
    assert env["api"].post("/api/projects", headers={"x-csrf-token": csrf}, json={"name": "x", "repo": f"a/{uuid.uuid4().hex[:6]}"}).status_code == 201


def test_x_tenant_id_without_membership_is_403(env):
    login(env)
    other = env["create_tenant"]("t-" + uuid.uuid4().hex[:6])
    assert env["api"].get("/api/projects", headers={"x-tenant-id": other}).status_code == 403
    assert env["api"].get("/api/projects", headers={"x-tenant-id": "not-a-uuid"}).status_code == 403


def test_role_scope_mapping_defined_once():
    read = {"findings:read", "projects:read", "jobs:read"}
    assert ROLE_SCOPES["owner"] == ROLE_SCOPES["admin"] == frozenset(SCOPES)
    assert ROLE_SCOPES["member"] == frozenset(read | {"jobs:submit"})
    assert ROLE_SCOPES["viewer"] == frozenset(read)


# ---------------- bearer unchanged

def test_bearer_still_works_and_is_csrf_exempt(env):
    t = env["db"].create_tenant("t-" + uuid.uuid4().hex[:6])
    tok = env["idp"].issue("svc", t, API, SCOPES)
    r = env["api"].post("/api/projects", headers={"Authorization": "Bearer " + tok}, json={"name": "x", "repo": "a/b"})
    assert r.status_code == 201
    # a bearer header takes precedence over any cookie
    login(env)
    r = env["api"].get("/api/projects", headers={"Authorization": "Bearer " + tok})
    assert [p["repo"] for p in r.json()] == ["a/b"]


# ---------------- rate limiting

def test_auth_routes_rate_limited_per_ip(env):
    for _ in range(20):
        assert env["api"].get("/auth/login", follow_redirects=False).status_code == 302
    assert env["api"].get("/auth/login", follow_redirects=False).status_code == 429
    assert env["api"].get("/auth/me").status_code == 429
    env["clock"].t += 60
    assert env["api"].get("/auth/login", follow_redirects=False).status_code == 302


def test_repeated_callback_failures_lock_out_ip(env):
    for _ in range(5):
        assert env["api"].get("/auth/callback?code=x&state=y", follow_redirects=False).status_code == 400
    env["clock"].t += 60   # bucket refilled, failure window still open
    cb = start_login(env)
    assert callback(env, cb).status_code == 429
    env["clock"].t += 15 * 60
    cb = start_login(env)
    assert callback(env, cb).status_code == 303


def test_rate_limiter_unit():
    clk = Clock(); rl = RateLimiter(clock=clk)
    assert all(rl.allow("1.2.3.4") for _ in range(20)) and not rl.allow("1.2.3.4")
    assert rl.allow("5.6.7.8")
    clk.t += 3   # 1 token per 3s
    assert rl.allow("1.2.3.4") and not rl.allow("1.2.3.4")


# ---------------- insecure dev cookies

def test_cookie_secure_0_over_http(db, store, mirror, idp, tmp_path):
    api, _ = _build(db, store, mirror, idp, tmp_path, secure=False, base="http://testserver")
    e = dict(api=api, idp_http=idp[1])
    r = callback(e, start_login(e))
    assert r.status_code == 303
    sc = _set_cookie(r, "__Host-sid")
    assert "secure" not in sc.lower() and "httponly" in sc.lower()
    assert api.get("/auth/me").status_code == 200


def test_cookie_secure_setting_parsing():
    from remediation.api.auth_routes import cookie_secure_from_env
    assert cookie_secure_from_env({}) is True
    assert cookie_secure_from_env({"COOKIE_SECURE": "1"}) is True
    assert cookie_secure_from_env({"COOKIE_SECURE": "0"}) is False


# ---------------- ID token validation (unit)

def _oidc(i):
    return OIDCClient(issuer=ISS, client_id=CLIENT, authorize_url=ISS + "/authorize", token_url=ISS + "/token",
                      redirect_uri=CALLBACK, http=None, jwks=i.jwks())


def _id_token(i, **over):
    now = int(time.time())
    claims = {"iss": ISS, "sub": "s1", "aud": CLIENT, "iat": now, "exp": now + 300, "nonce": "n1", "email": "a@example.com", "email_verified": True}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, i.key, algorithm="RS256", headers={"kid": i.kid})


@pytest.mark.parametrize("over", [{"nonce": "other"}, {"aud": "other-client"}, {"iss": "https://evil"}, {"exp": int(time.time()) - 3600},
                                  {"nonce": None}, {"aud": [CLIENT, "x"], "azp": "x"}])
def test_id_token_rejections(over):
    i = devidp.DevIdP(ISS)
    with pytest.raises(CallbackError):
        _oidc(i).verify_id_token(_id_token(i, **over), "n1")


def test_id_token_wrong_key_and_hs256_rejected():
    i = devidp.DevIdP(ISS)
    with pytest.raises(CallbackError):
        _oidc(i).verify_id_token(_id_token(devidp.DevIdP(ISS)), "n1")
    hs = jwt.encode({"iss": ISS, "sub": "s", "aud": CLIENT, "exp": int(time.time()) + 99, "iat": int(time.time()), "nonce": "n1"},
                    "k" * 32, algorithm="HS256", headers={"kid": i.kid})
    with pytest.raises(CallbackError):
        _oidc(i).verify_id_token(hs, "n1")


@pytest.mark.parametrize("val,expected", [(True, True), ("true", True), (False, False), ("false", False), ("True", False), (1, False), (None, False)])
def test_email_verified_strictness(val, expected):
    i = devidp.DevIdP(ISS)
    claims = _oidc(i).verify_id_token(_id_token(i, email_verified=val), "n1")
    from remediation.api.auth_routes import email_verified
    assert email_verified(claims) is expected


# ---------------- dev IdP code flow

def _challenge(v): return base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


def _authorize(http, **over):
    q = {"response_type": "code", "client_id": CLIENT, "redirect_uri": CALLBACK, "state": "s", "nonce": "n",
         "code_challenge": _challenge("v" * 50), "code_challenge_method": "S256", "login_hint": "u1", "email": "a@example.com"}
    q.update(over)
    return http.get("/authorize?" + urlencode({k: v for k, v in q.items() if v is not None}), follow_redirects=False)


def _code(r): return parse_qs(urlparse(r.headers["location"]).query)["code"][0]


def _token(http, code, verifier="v" * 50, redirect_uri=CALLBACK):
    return http.post("/token", data={"grant_type": "authorization_code", "code": code, "client_id": CLIENT,
                                     "redirect_uri": redirect_uri, "code_verifier": verifier})


def test_devidp_code_flow_single_use(idp):
    i, http = idp
    r = _authorize(http)
    assert r.status_code == 302 and parse_qs(urlparse(r.headers["location"]).query)["state"] == ["s"]
    code = _code(r)
    t = _token(http, code)
    assert t.status_code == 200
    claims = jwt.decode(t.json()["id_token"], i.key.public_key(), algorithms=["RS256"], audience=CLIENT, issuer=ISS)
    assert claims["sub"] == "u1" and claims["nonce"] == "n" and claims["email_verified"] is True
    assert _token(http, code).status_code == 400            # replay


@pytest.mark.parametrize("over", [{"code_challenge_method": "plain"}, {"code_challenge_method": None}, {"code_challenge": None},
                                  {"redirect_uri": "https://evil/cb"}, {"client_id": "other"}, {"response_type": "token"}])
def test_devidp_authorize_rejects(idp, over):
    assert _authorize(idp[1], **over).status_code == 400


def test_devidp_token_checks_verifier_and_redirect(idp):
    http = idp[1]
    assert _token(http, _code(_authorize(http)), verifier="w" * 50).status_code == 400
    assert _token(http, _code(_authorize(http)), redirect_uri="http://testserver/auth/callback").status_code == 400


def test_devidp_code_expires(idp, monkeypatch):
    http = idp[1]
    code = _code(_authorize(http))
    real = time.time
    monkeypatch.setattr(devidp.time, "time", lambda: real() + 120)
    assert _token(http, code).status_code == 400


def test_devidp_client_credentials_unchanged(idp):
    i, http = idp
    r = http.post("/token", data={"client_secret": "dev-secret", "tenant_id": "t1", "audience": API, "scope": "projects:read"})
    assert r.status_code == 200 and r.json()["token_type"] == "Bearer"
    assert TokenValidator(ISS, API, jwks=i.jwks()).validate(r.json()["access_token"]).tenant == "t1"
    assert http.post("/token", data={"client_secret": "bad", "tenant_id": "t1", "audience": API, "scope": "x"}).status_code == 401


def test_devidp_refuses_without_flag(monkeypatch):
    monkeypatch.delenv("DEV_IDP", raising=False)
    with pytest.raises(SystemExit):
        devidp.create_app(idp=devidp.DevIdP(ISS), client_secret="x")


def test_session_store_hash_only(db):
    acct = AccountStore(db, SALT).sign_in("https://idp.test", "s-" + uuid.uuid4().hex, _email(), True, "x")
    ss = SessionStore(db)
    raw, csrf = ss.create(acct.id)
    with db.account(acct.id) as c:
        assert c.execute(text("SELECT id_hash FROM sessions")).scalar() == hashlib.sha256(raw.encode()).hexdigest()
    assert ss.lookup(raw).account_id == acct.id and ss.lookup(raw).csrf_token == csrf
    assert ss.revoke(raw) is True and ss.lookup(raw) is None and ss.revoke(raw) is False


def test_bootstrap_browser_auth_only_when_configured(db):
    from remediation.bootstrap import build_browser_auth

    class Secrets:
        def get(self, name): return {"session_state_key": "k", "account_identity_salt": "s"}[name]
    assert build_browser_auth(db, Secrets(), {}) is None
    b = build_browser_auth(db, Secrets(), {"OIDC_CLIENT_ID": CLIENT, "OIDC_ISSUER": ISS, "OIDC_AUTHORIZE_URL": ISS + "/authorize",
                                           "OIDC_TOKEN_URL": ISS + "/token", "OIDC_JWKS_URI": ISS + "/jwks", "PUBLIC_URL": API + "/",
                                           "COOKIE_SECURE": "0"})
    assert b.oidc.redirect_uri == CALLBACK and b.cookie_secure is False and b.oidc.client_secret is None
