"""'Continue with Bitbucket' routes (browser session only, Bitbucket Cloud / bitbucket.org only). Mirrors gitlab_routes.py; OFF
until the OAuth consumer's key and secret exist in the secret store (`bitbucket_oauth_client_id`,
`bitbucket_oauth_client_secret`).

- `GET /auth/bitbucket/start[?mode=popup|redirect]` -> 302 to Bitbucket (authorization code; the consumer's scopes are fixed in
  Bitbucket so none is sent; no PKCE). The state lives in a short-lived `__Host-bb-link` cookie (HttpOnly, SameSite=Lax,
  sealed, bound to this session and tenant).
- `GET /auth/bitbucket/callback` -> checks state (constant time, single use), the session binding and the tenant, exchanges the
  code SERVER-SIDE (HTTP Basic with the consumer's key and secret) and stores the token pair write-only. Popup mode answers a
  tiny page that postMessage()s {type:'arachne-bitbucket', ok} to window.opener at this site's exact origin; redirect mode
  returns to /app#connect.
- `GET /v1/scm/bitbucket/status|repos?workspace=|owners` (owners = the person's workspaces),
  `POST /v1/scm/bitbucket/connect {repos:[workspace/repo,...]}`, `DELETE /v1/scm/bitbucket` (Bitbucket has no revocation
  endpoint: delete the stored token pair and any connection copy of it; the person removes the consumer in Bitbucket).
- `POST /v1/scaffold/publish {provider: "bitbucket", owner: <workspace>, ...}` is dispatched here from the (GitHub) publish route.
The token never appears in a response, log, audit record or URL. Every refusal is `{error, detail, field}`.
"""
from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import bitbucket_link as L
from .. import obs
from .. import scaffold as S
from ..auth import AuthError, Principal
from ..github_link import drop_token_copies
from .auth_routes import SESSION_COOKIE, RateLimiter, _client_ip, _ct_equal
from .github_routes import _body, _err, popup_page
from .oauth_common import StateSealer
from .scaffold_routes import _in_thread, _registry

log = logging.getLogger("remediation.bitbucket_routes")
LINK_COOKIE = "__Host-bb-link"
LINK_TTL = 600
_AAD = b"bitbucket-link-state"
NOT_CONFIGURED = "Bitbucket sign-in is not configured yet."


def bitbucket_router(svc, browser, public_url: str, *, limiter: RateLimiter | None = None, env=os.environ,
                  publishers: dict | None = None) -> APIRouter:
    """`publishers` is the dict handed to github_router: this router registers its publish handler under "bitbucket"."""
    r = APIRouter()
    limiter = limiter or RateLimiter(rate=40, per=60.0)
    origin = public_url.rstrip("/")
    redirect_uri = origin + "/auth/bitbucket/callback"
    used: dict[str, float] = {}
    sealer = StateSealer(browser.state_key, _AAD)
    default_http = httpx.Client(timeout=15, follow_redirects=False)

    def http():
        return getattr(svc, "bitbucket_http", None) or default_http

    def page(ok, title, text, reason=""):
        return popup_page(origin, ok, title, text, reason, "bitbucket", "Bitbucket")

    def cookie_kw() -> dict:
        return {"httponly": True, "secure": browser.cookie_secure, "samesite": "lax", "path": "/"}

    def session_hash(request: Request) -> str:
        return hashlib.sha256(request.cookies.get(SESSION_COOKIE, "").encode()).hexdigest()[:32]

    def cfg():
        return L.load_config(svc, env)

    def person(request: Request) -> Principal:
        if request.headers.get("authorization") or not browser.has_session_cookie(request):
            raise AuthError("a signed-in browser session is required to use Bitbucket", 401)
        p = browser.principal(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        if not limiter.allow(f"{p.tenant}:{p.sub}"): raise HTTPException(429, "too many requests")
        obs.tenant_ctx.set(p.tenant)
        return p

    def user_client(p: Principal) -> L.BitbucketUser:
        link = L.read_link(svc, p.tenant, p.account_id)
        if link is None:
            raise L.BitbucketError("bitbucket_not_linked", "Continue with Bitbucket first.", 409)
        if link.get("expired"):
            raise L.BitbucketError("bitbucket_reauth", "Your Bitbucket sign-in expired. Choose Continue with Bitbucket again.", 409)
        t, a = p.tenant, p.account_id
        return L.BitbucketUser(link, http(), cfg=cfg(), redirect_uri=redirect_uri,
                            save=lambda d: L.save_link(svc, t, a, d), reload=lambda: L.read_link(svc, t, a),
                            on_rotate=lambda old, new: L.rotate_token_copies(svc, t, old, new))

    def refused(e: L.BitbucketError) -> JSONResponse:
        return JSONResponse(e.body(), e.status)

    # ---------------------------------------------------------------- the OAuth flow
    def fail(status: int, title: str, text: str, reason: str):
        resp = HTMLResponse(page(False, title, text, reason), status, headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    @r.get("/auth/bitbucket/start")
    def start(request: Request, mode: str = "popup"):
        ip = _client_ip(request)
        if not browser.limiter.allow(ip): raise HTTPException(429, "too many requests")
        mode = "redirect" if mode == "redirect" else "popup"
        try: s = browser.session(request)
        except AuthError: return RedirectResponse("/auth/login", 302)
        c = cfg()
        if c is None:
            return HTMLResponse(page(False, NOT_CONFIGURED, "An operator has not set up the Bitbucket OAuth consumer for this "
                                     "Arachne yet. You can still connect a repository by URL.", "not_configured"),
                                headers={"cache-control": "no-store"})
        try: p = browser.mine(s.account_id).sessions.principal(s.account_id, None)
        except Exception: return RedirectResponse("/auth/login", 302)
        state = secrets.token_urlsafe(32)
        q = httpx.QueryParams({"client_id": c.client_id, "response_type": "code", "state": state})
        resp = RedirectResponse(f"{L.AUTHORIZE_URL}?{q}", 302)
        resp.set_cookie(LINK_COOKIE, sealer.seal({"s": state, "a": str(s.account_id), "t": str(p.tenant),
                                                  "h": session_hash(request), "m": mode, "k": "bb", "e": time.time() + LINK_TTL}),
                        max_age=LINK_TTL, **cookie_kw())
        return resp

    @r.get("/auth/bitbucket/callback")
    def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
        ip = _client_ip(request)
        if browser.limiter.locked(ip):
            return fail(429, "Too many attempts", "Wait a few minutes, then try again.", "rate_limited")
        st = sealer.unseal(request.cookies.get(LINK_COOKIE))
        mode = "redirect" if (st or {}).get("m") == "redirect" else "popup"
        sh = hashlib.sha256((state or "").encode()).hexdigest()
        now = time.time()
        for k in [k for k, t in used.items() if t < now]: used.pop(k, None)
        bad = (st is None or st.get("k") != "bb" or not state or not _ct_equal(state, str(st.get("s", ""))) or sh in used)
        if not bad:
            try:
                s = browser.session(request)
                p = browser.mine(s.account_id).sessions.principal(s.account_id, None)
                bad = (str(s.account_id) != st.get("a") or str(p.tenant) != st.get("t")
                       or not _ct_equal(session_hash(request), str(st.get("h", ""))))
            except Exception:
                bad = True
        if bad:
            browser.limiter.record_failure(ip)
            return fail(400, "Your Bitbucket link expired", "This page is only valid for 10 minutes and only in the browser that "
                        "started it. Close it and choose Continue with Bitbucket again.", "invalid_state")
        used[sh] = now + LINK_TTL
        if error or not code:
            return fail(400, "Bitbucket sign-in was cancelled",
                        "Bitbucket did not grant access. Nothing was changed. Close this window and try again whenever you're ready.", "denied")
        c = cfg()
        if c is None:
            return fail(200, NOT_CONFIGURED, "An operator has not set up the Bitbucket OAuth consumer yet.", "not_configured")
        try:
            link = L.exchange_code(http(), c, code)
            login = L.BitbucketUser(link, http(), cfg=c, redirect_uri=redirect_uri).user()["login"]
            prev = L.read_link(svc, str(st["t"]), str(st["a"]))
            L.save_link(svc, str(st["t"]), str(st["a"]), {**link, "login": login})
            if prev and prev["token"] != link["token"]:      # private repositories connected earlier hold a copy of the old token
                L.rotate_token_copies(svc, str(st["t"]), prev["token"], link["token"])
        except L.BitbucketError as e:
            browser.limiter.record_failure(ip)
            return fail(400 if e.status < 500 else 502, "Bitbucket did not complete the sign-in",
                        "Nothing was changed. Close this window and try again; if it keeps happening, see the troubleshooting guide.",
                        "exchange_failed")
        svc.audit(str(st["t"]), str(st["a"]), "scm.bitbucket_link", "bitbucket", {"login": login})
        obs.log(log, logging.INFO, "bitbucket account linked")
        if mode == "redirect":
            resp = RedirectResponse("/app?bitbucket=ok#connect", 303)
        else:
            resp = HTMLResponse(page(True, "Bitbucket connected", f"You're signed in to Bitbucket as {login}. This window closes by itself."),
                                headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    # ---------------------------------------------------------------- status, repositories, connect, disconnect
    @r.get("/v1/scm/bitbucket/status")
    def status(p: Principal = Depends(person)):
        p.require("projects:read")
        link = L.read_link(svc, p.tenant, p.account_id)
        expired = bool(link and link.get("expired"))
        return {"configured": cfg() is not None, "linked": link is not None and not expired, "expired": expired,
                "login": link.get("login") if link else None, "redirect_uri": redirect_uri}

    @r.get("/v1/scm/bitbucket/repos")
    async def repos(workspace: str = "", q: str = "", page: int = 1, per_page: int = 30, p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gl = user_client(p)
            if not workspace:                                  # default: the person's first workspace
                spaces = await _in_thread(gl.workspaces)
                workspace = spaces[0]["slug"] if spaces else ""
            out = await _in_thread(L.list_repos, gl, workspace, q, page, per_page)
        except L.BitbucketError as e:
            return refused(e)
        except PermissionError:
            return _err("invalid_workspace", "That is not an allowed workspace name.", field="workspace")
        have = {str(x.get("repo", "")).lower() for x in svc.projects(p.tenant)}
        for x in out["repos"]: x["connected"] = f"{L.HOST}/{x['full_name']}".lower() in have
        return out

    @r.get("/v1/scm/bitbucket/owners")
    async def owners(p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gl = user_client(p)
            spaces = await _in_thread(gl.workspaces)
        except L.BitbucketError as e:
            return refused(e)
        return {"owners": [{"login": w["slug"], "kind": "org", "name": w["name"]} for w in spaces]}

    @r.post("/v1/scm/bitbucket/connect")
    async def connect(request: Request, p: Principal = Depends(person)):
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        names = data.get("repos")
        p.require("projects:write")
        try:
            gl = user_client(p)
            # a private repository stores the token as that connection's own secret, which needs pr:open (owner/admin)
            results = await _in_thread(lambda: L.connect_repos(svc, gl, p.tenant, p.sub, p.account_id, names,
                                                               can_store_token="pr:open" in p.scopes))
        except L.BitbucketError as e:
            return refused(e)
        except PermissionError:
            return _err("invalid_repo", "That is not an allowed repository name.", field="repos")
        return {"results": results, "connected": sum(1 for x in results if x["ok"])}

    @r.delete("/v1/scm/bitbucket")
    async def unlink(p: Principal = Depends(person)):
        """Their own sign-in, so any role may remove it: delete the stored token pair and any connection secret that holds a
        copy of the same access token. Bitbucket Cloud has no token-revocation endpoint, so `revoked` is always false and the
        person removes the Arachne consumer under Bitbucket personal settings, OAuth, Authorized apps."""
        link = L.read_link(svc, p.tenant, p.account_id)
        revoked, removed = False, 0                   # never revoked at Bitbucket: there is no documented endpoint for it
        if link is not None:
            try:
                removed = await _in_thread(drop_token_copies, svc, p.tenant, p.sub, link["token"], "bitbucket")
                L.delete_link(svc, p.tenant, p.account_id)
            except L.BitbucketError as e: return refused(e)
            svc.audit(p.tenant, p.sub, "scm.bitbucket_unlink", "bitbucket", {"login": link.get("login"), "revoked": revoked, "connections": removed})
        return {"revoked": revoked, "connections_cleared": removed}

    # ---------------------------------------------------------------- new project -> new Bitbucket repository
    async def publish(p: Principal, data: dict):
        priv = data.get("private", True)
        owner = data.get("owner")                         # the workspace (required: Bitbucket has no default)
        if not isinstance(priv, bool): return _err("invalid_private", "'private' must be true or false.", field="private")
        if owner is not None and not isinstance(owner, str): return _err("invalid_owner", "'owner' must be text.", field="owner")
        try:
            name = L.check_repo_name(data.get("repo_name"))
            plan = await _in_thread(lambda: S.plan(data.get("language"), data.get("packages", []), data.get("project_name"),
                                                   registry=_registry(svc), vulns=getattr(svc, "vulns", None)))
            gl = user_client(p)
            out = await _in_thread(lambda: L.publish(gl, plan.files, name, priv, owner or None,
                                                     "Initial project setup generated by Arachne"))
        except S.ScaffoldError as e:
            return JSONResponse(e.body(), e.status)
        except L.BitbucketError as e:
            return refused(e)
        svc.audit(p.tenant, p.sub, "scaffold.publish", out["repo"]["full_name"],
                  {"provider": "bitbucket", "repo": out["repo"]["full_name"], "visibility": out["repo"]["visibility"], "files": out["files"]})
        return JSONResponse({**out, "vulnerability_check": plan.check}, 201)

    if publishers is not None: publishers["bitbucket"] = publish
    return r
