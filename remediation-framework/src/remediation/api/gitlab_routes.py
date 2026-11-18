"""'Continue with GitLab' routes (browser session only, gitlab.com only). Mirrors github_routes.py; OFF until the OAuth
application's id and secret exist in the secret store (`gitlab_oauth_client_id`, `gitlab_oauth_client_secret`).

- `GET /auth/gitlab/start[?mode=popup|redirect]` -> 302 to GitLab (authorization code + PKCE S256). State and the verifier
  live in a short-lived `__Host-gl-link` cookie (HttpOnly, SameSite=Lax, sealed, bound to this session and tenant).
- `GET /auth/gitlab/callback` -> checks state (constant time, single use), the session binding and the tenant, exchanges the
  code SERVER-SIDE and stores the token pair write-only. Popup mode answers a tiny page that postMessage()s
  {type:'arachne-gitlab', ok} to window.opener at this site's exact origin; redirect mode returns to /app#connect.
- `GET /v1/scm/gitlab/status|repos|owners`, `POST /v1/scm/gitlab/connect {repos:[group/project,...]}`,
  `DELETE /v1/scm/gitlab` (revoke at GitLab + delete the stored token pair and any connection copy of it).
- `POST /v1/scaffold/publish {provider: "gitlab", ...}` is dispatched here from the (GitHub) publish route.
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

from .. import gitlab_link as L
from .. import obs
from .. import scaffold as S
from ..auth import AuthError, Principal
from ..github_link import drop_token_copies
from .auth_routes import SESSION_COOKIE, RateLimiter, _client_ip, _ct_equal, _s256
from .github_routes import _body, _err, popup_page
from .oauth_common import StateSealer
from .scaffold_routes import _in_thread, _registry

log = logging.getLogger("remediation.gitlab_routes")
LINK_COOKIE = "__Host-gl-link"
LINK_TTL = 600
_AAD = b"gitlab-link-state"
NOT_CONFIGURED = "GitLab sign-in is not configured yet."


def gitlab_router(svc, browser, public_url: str, *, limiter: RateLimiter | None = None, env=os.environ,
                  publishers: dict | None = None) -> APIRouter:
    """`publishers` is the dict handed to github_router: this router registers its publish handler under "gitlab"."""
    r = APIRouter()
    limiter = limiter or RateLimiter(rate=40, per=60.0)
    origin = public_url.rstrip("/")
    redirect_uri = origin + "/auth/gitlab/callback"
    used: dict[str, float] = {}
    sealer = StateSealer(browser.state_key, _AAD)
    default_http = httpx.Client(timeout=15, follow_redirects=False)

    def http():
        return getattr(svc, "gitlab_http", None) or default_http

    def page(ok, title, text, reason=""):
        return popup_page(origin, ok, title, text, reason, "gitlab", "GitLab")

    def cookie_kw() -> dict:
        return {"httponly": True, "secure": browser.cookie_secure, "samesite": "lax", "path": "/"}

    def session_hash(request: Request) -> str:
        return hashlib.sha256(request.cookies.get(SESSION_COOKIE, "").encode()).hexdigest()[:32]

    def cfg():
        return L.load_config(svc, env)

    def person(request: Request) -> Principal:
        if request.headers.get("authorization") or not browser.has_session_cookie(request):
            raise AuthError("a signed-in browser session is required to use GitLab", 401)
        p = browser.principal(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        if not limiter.allow(f"{p.tenant}:{p.sub}"): raise HTTPException(429, "too many requests")
        obs.tenant_ctx.set(p.tenant)
        return p

    def user_client(p: Principal) -> L.GitLabUser:
        link = L.read_link(svc, p.tenant, p.account_id)
        if link is None:
            raise L.GitLabError("gitlab_not_linked", "Continue with GitLab first.", 409)
        if link.get("expired"):
            raise L.GitLabError("gitlab_reauth", "Your GitLab sign-in expired. Choose Continue with GitLab again.", 409)
        t, a = p.tenant, p.account_id
        return L.GitLabUser(link, http(), cfg=cfg(), redirect_uri=redirect_uri,
                            save=lambda d: L.save_link(svc, t, a, d), reload=lambda: L.read_link(svc, t, a),
                            on_rotate=lambda old, new: L.rotate_token_copies(svc, t, old, new))

    def refused(e: L.GitLabError) -> JSONResponse:
        return JSONResponse(e.body(), e.status)

    # ---------------------------------------------------------------- the OAuth flow
    def fail(status: int, title: str, text: str, reason: str):
        resp = HTMLResponse(page(False, title, text, reason), status, headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    @r.get("/auth/gitlab/start")
    def start(request: Request, mode: str = "popup"):
        ip = _client_ip(request)
        if not browser.limiter.allow(ip): raise HTTPException(429, "too many requests")
        mode = "redirect" if mode == "redirect" else "popup"
        try: s = browser.session(request)
        except AuthError: return RedirectResponse("/auth/login", 302)
        c = cfg()
        if c is None:
            return HTMLResponse(page(False, NOT_CONFIGURED, "An operator has not set up the GitLab OAuth application for this "
                                     "Arachne yet. You can still connect a project by URL.", "not_configured"),
                                headers={"cache-control": "no-store"})
        try: p = browser.mine(s.account_id).sessions.principal(s.account_id, None)
        except Exception: return RedirectResponse("/auth/login", 302)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        q = httpx.QueryParams({"client_id": c.client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": L.SCOPE,
                               "state": state, "code_challenge": _s256(verifier), "code_challenge_method": "S256"})
        resp = RedirectResponse(f"{L.AUTHORIZE_URL}?{q}", 302)
        resp.set_cookie(LINK_COOKIE, sealer.seal({"s": state, "v": verifier, "a": str(s.account_id), "t": str(p.tenant),
                                                  "h": session_hash(request), "m": mode, "k": "gl", "e": time.time() + LINK_TTL}),
                        max_age=LINK_TTL, **cookie_kw())
        return resp

    @r.get("/auth/gitlab/callback")
    def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
        ip = _client_ip(request)
        if browser.limiter.locked(ip):
            return fail(429, "Too many attempts", "Wait a few minutes, then try again.", "rate_limited")
        st = sealer.unseal(request.cookies.get(LINK_COOKIE))
        mode = "redirect" if (st or {}).get("m") == "redirect" else "popup"
        sh = hashlib.sha256((state or "").encode()).hexdigest()
        now = time.time()
        for k in [k for k, t in used.items() if t < now]: used.pop(k, None)
        bad = (st is None or st.get("k") != "gl" or not state or not _ct_equal(state, str(st.get("s", ""))) or sh in used)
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
            return fail(400, "Your GitLab link expired", "This page is only valid for 10 minutes and only in the browser that "
                        "started it. Close it and choose Continue with GitLab again.", "invalid_state")
        used[sh] = now + LINK_TTL
        if error or not code:
            return fail(400, "GitLab sign-in was cancelled",
                        "GitLab did not grant access. Nothing was changed. Close this window and try again whenever you're ready.", "denied")
        c = cfg()
        if c is None:
            return fail(200, NOT_CONFIGURED, "An operator has not set up the GitLab OAuth application yet.", "not_configured")
        try:
            link = L.exchange_code(http(), c, code, redirect_uri, str(st["v"]))
            login = L.GitLabUser(link, http(), cfg=c, redirect_uri=redirect_uri).user()["username"]
            prev = L.read_link(svc, str(st["t"]), str(st["a"]))
            L.save_link(svc, str(st["t"]), str(st["a"]), {**link, "login": login})
            if prev and prev["token"] != link["token"]:      # private projects connected earlier hold a copy of the old token
                L.rotate_token_copies(svc, str(st["t"]), prev["token"], link["token"])
        except L.GitLabError as e:
            browser.limiter.record_failure(ip)
            return fail(400 if e.status < 500 else 502, "GitLab did not complete the sign-in",
                        "Nothing was changed. Close this window and try again; if it keeps happening, see the troubleshooting guide.",
                        "exchange_failed")
        svc.audit(str(st["t"]), str(st["a"]), "scm.gitlab_link", "gitlab", {"login": login})
        obs.log(log, logging.INFO, "gitlab account linked")
        if mode == "redirect":
            resp = RedirectResponse("/app?gitlab=ok#connect", 303)
        else:
            resp = HTMLResponse(page(True, "GitLab connected", f"You're signed in to GitLab as {login}. This window closes by itself."),
                                headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    # ---------------------------------------------------------------- status, projects, connect, disconnect
    @r.get("/v1/scm/gitlab/status")
    def status(p: Principal = Depends(person)):
        p.require("projects:read")
        link = L.read_link(svc, p.tenant, p.account_id)
        expired = bool(link and link.get("expired"))
        return {"configured": cfg() is not None, "linked": link is not None and not expired, "expired": expired,
                "login": link.get("login") if link else None, "redirect_uri": redirect_uri}

    @r.get("/v1/scm/gitlab/repos")
    async def repos(q: str = "", page: int = 1, per_page: int = 30, p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gl = user_client(p)
            out = await _in_thread(L.list_repos, gl, q, page, per_page)
        except L.GitLabError as e:
            return refused(e)
        have = {str(x.get("repo", "")).lower() for x in svc.projects(p.tenant)}
        for x in out["repos"]: x["connected"] = f"{L.HOST}/{x['full_name']}".lower() in have
        return out

    @r.get("/v1/scm/gitlab/owners")
    async def owners(p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gl = user_client(p)
            me = (await _in_thread(gl.user))["username"]
            groups = await _in_thread(gl.namespaces)
        except L.GitLabError as e:
            return refused(e)
        return {"owners": [{"login": me, "kind": "user"}] + [{"login": g["full_path"], "kind": "org"} for g in groups
                                                                if g["kind"] == "group"]}

    @r.post("/v1/scm/gitlab/connect")
    async def connect(request: Request, p: Principal = Depends(person)):
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        names = data.get("repos")
        p.require("projects:write")
        try:
            gl = user_client(p)
            # a private project stores the token as that connection's own secret, which needs pr:open (owner/admin)
            results = await _in_thread(lambda: L.connect_repos(svc, gl, p.tenant, p.sub, p.account_id, names,
                                                               can_store_token="pr:open" in p.scopes))
        except L.GitLabError as e:
            return refused(e)
        except PermissionError:
            return _err("invalid_repo", "That is not an allowed project name.", field="repos")
        return {"results": results, "connected": sum(1 for x in results if x["ok"])}

    @r.delete("/v1/scm/gitlab")
    async def unlink(p: Principal = Depends(person)):
        """Their own sign-in, so any role may remove it: revoke at GitLab (best effort), delete the stored token pair and
        any connection secret that holds a copy of the same access token."""
        link = L.read_link(svc, p.tenant, p.account_id)
        revoked, removed = False, 0
        if link is not None:
            c = cfg()
            if c is not None: revoked = await _in_thread(L.revoke_grant, http(), c, link)
            try:
                removed = await _in_thread(drop_token_copies, svc, p.tenant, p.sub, link["token"], "gitlab")
                L.delete_link(svc, p.tenant, p.account_id)
            except L.GitLabError as e: return refused(e)
            svc.audit(p.tenant, p.sub, "scm.gitlab_unlink", "gitlab", {"login": link.get("login"), "revoked": revoked, "connections": removed})
        return {"revoked": revoked, "connections_cleared": removed}

    # ---------------------------------------------------------------- new project -> new GitLab project
    async def publish(p: Principal, data: dict):
        priv = data.get("private", True)
        owner = data.get("owner")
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
        except L.GitLabError as e:
            return refused(e)
        svc.audit(p.tenant, p.sub, "scaffold.publish", out["repo"]["full_name"],
                  {"provider": "gitlab", "repo": out["repo"]["full_name"], "visibility": out["repo"]["visibility"], "files": out["files"]})
        return JSONResponse({**out, "vulnerability_check": plan.check}, 201)

    if publishers is not None: publishers["gitlab"] = publish
    return r
