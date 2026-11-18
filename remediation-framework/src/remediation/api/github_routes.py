"""'Continue with GitHub' routes (browser session only). The feature is OFF until the OAuth App's id and secret exist in
the secret store (`github_oauth_client_id`, `github_oauth_client_secret`); until then the UI shows a plain note.

- `GET /auth/github/start[?mode=popup|redirect]` -> 302 to GitHub. A signed-in person only. State and a PKCE verifier
  live in a short-lived `__Host-gh-link` cookie (HttpOnly, SameSite=Lax, AES-GCM sealed under the session-state key
  with its own AAD) that is also bound to this session and tenant.
- `GET /auth/github/callback` -> checks state (constant time, single use), the session binding and the tenant, then
  exchanges the code SERVER-SIDE and stores the access token write-only in the secret store. Popup mode answers a tiny
  page that postMessage()s {type:'arachne-github', ok} to window.opener with this site's exact origin and closes
  itself; redirect mode (popup blocked) sends the browser back to /app#connect.
- `GET /v1/scm/github/status`, `GET /v1/scm/github/repos?q&page&per_page`, `GET /v1/scm/github/owners`,
  `POST /v1/scm/github/connect {repos:[owner/repo,...]}`, `DELETE /v1/scm/github` (revoke + delete the stored token).
- `POST /v1/scaffold/publish {language, project_name, packages, repo_name, private, owner?}` -> creates the repository
  with the person's own token and pushes the generated files in one commit.
The token never appears in a response, log, audit record or URL. Every refusal is `{error, detail, field}`.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import secrets
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import github_link as G
from .. import obs
from .. import scaffold as S
from ..auth import AuthError, Principal
from . import web_assets
from .oauth_common import StateSealer
from .auth_routes import SESSION_COOKIE, RateLimiter, _client_ip, _ct_equal, _s256
from .scaffold_routes import _in_thread, _registry

log = logging.getLogger("remediation.github_routes")
LINK_COOKIE = "__Host-gh-link"
LINK_TTL = 600
_AAD = b"github-link-state"
MAX_BODY = 65536
NOT_CONFIGURED = "GitHub sign-in is not configured yet."


def _err(code: str, detail: str, status: int = 422, field: str | None = None, **extra) -> JSONResponse:
    return JSONResponse({"error": code, "detail": detail, "field": field, **extra}, status)


async def _body(request: Request) -> dict | JSONResponse:
    raw = await request.body()
    if len(raw) > MAX_BODY: return _err("too_large", "The request is too large.", 413)
    try: data = json.loads(raw or b"{}")
    except ValueError: return _err("invalid_json", "The request body is not valid JSON.")
    return data if isinstance(data, dict) else _err("invalid_json", "The request body must be a JSON object.")


def popup_page(origin: str, ok: bool, title: str, text: str, reason: str = "", provider: str = "github",
               label: str = "GitHub") -> str:
    """The page the provider's redirect lands on in the popup: tells the opener (and only the opener, at this exact
    origin) and closes itself; the visible text is the fallback when there is no opener. Shared with GitLab."""
    msg = {"type": f"arachne-{provider}", "ok": ok}
    if reason: msg["reason"] = reason
    js = ("(function(){try{if(window.opener&&!window.opener.closed){window.opener.postMessage("
          + json.dumps(msg, separators=(",", ":")) + "," + json.dumps(origin) + ");}}catch(e){}"
          "setTimeout(function(){try{window.close();}catch(e){}},"
          + ("300" if ok else "60000") + ");})();").replace("</", "<\\/")
    esc = html.escape
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#eef7f6">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>{esc(label)} — Arachne</title>
<script id="theme-init"></script>
<link rel="stylesheet" href="/static/app.css">
</head>
<body class="app">
<header class="bar glass"><div class="wrap bar-in">
<a class="brandmark" href="/" aria-label="Arachne home"><span class="glyph" aria-hidden="true"></span><b>ARACHNE</b></a>
{web_assets.THEME_BUTTON}
</div></header>
<main class="app wrap" id="main">
<div class="state glass login-fail" role="{'status' if ok else 'alert'}">
<div class="ring" aria-hidden="true"></div>
<div class="k">{esc(label)}</div>
<h1 class="lf-title">{esc(title)}</h1>
<p>{esc(text)}</p>
<div class="row"><a class="btn primary" href="/app#connect">Back to Arachne</a></div>
</div>
</main>
<script>{js}</script>
</body>
</html>
"""
    return web_assets.version_refs(web_assets.sync_theme(doc))


def github_router(svc, browser, public_url: str, *, limiter: RateLimiter | None = None, env=os.environ,
                  publishers: dict | None = None) -> APIRouter:
    """`publishers` maps another provider's name to its async `(principal, body) -> response` publish handler: the one
    `POST /v1/scaffold/publish` route dispatches on the body's `provider` (default github)."""
    r = APIRouter()
    limiter = limiter or RateLimiter(rate=40, per=60.0)
    publish_limiter = RateLimiter(rate=5, per=60.0)
    origin = public_url.rstrip("/")
    redirect_uri = origin + "/auth/github/callback"
    used: dict[str, float] = {}                          # state hashes already consumed (this process; best effort)
    sealer = StateSealer(browser.state_key, _AAD)
    seal, unseal = sealer.seal, sealer.unseal
    default_http = httpx.Client(timeout=15, follow_redirects=False)

    def http():
        return getattr(svc, "github_http", None) or default_http

    def cookie_kw() -> dict:
        return {"httponly": True, "secure": browser.cookie_secure, "samesite": "lax", "path": "/"}

    def session_hash(request: Request) -> str:
        return hashlib.sha256(request.cookies.get(SESSION_COOKIE, "").encode()).hexdigest()[:32]

    def cfg() -> G.OAuthConfig | None:
        return G.load_config(svc, env)

    def person(request: Request) -> Principal:
        if request.headers.get("authorization") or not browser.has_session_cookie(request):
            raise AuthError("a signed-in browser session is required to use GitHub", 401)
        p = browser.principal(request)                  # valid session + CSRF on mutations + live membership
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        if not limiter.allow(f"{p.tenant}:{p.sub}"): raise HTTPException(429, "too many requests")
        obs.tenant_ctx.set(p.tenant)
        return p

    def user_client(p: Principal) -> tuple[G.GitHubUser, str]:
        link = G.read_link(svc, p.tenant, p.account_id)
        if link is None:
            raise G.GitHubError("github_not_linked", "Continue with GitHub first.", 409)
        return G.GitHubUser(link["token"], http()), link["token"]

    def refused(e: G.GitHubError) -> JSONResponse:
        return JSONResponse(e.body(), e.status)

    # ---------------------------------------------------------------- the OAuth web flow
    def fail(request: Request, mode: str, status: int, title: str, text: str, reason: str):
        resp = HTMLResponse(popup_page(origin, False, title, text, reason), status, headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    @r.get("/auth/github/start")
    def start(request: Request, mode: str = "popup"):
        ip = _client_ip(request)
        if not browser.limiter.allow(ip): raise HTTPException(429, "too many requests")
        mode = "redirect" if mode == "redirect" else "popup"
        try: s = browser.session(request)
        except AuthError: return RedirectResponse("/auth/login", 302)
        c = cfg()
        if c is None:
            return HTMLResponse(popup_page(origin, False, NOT_CONFIGURED,
                                           "An operator has not set up the GitHub OAuth App for this Arachne yet. "
                                           "You can still connect a repository by URL.", "not_configured"),
                                headers={"cache-control": "no-store"})
        try: p = browser.mine(s.account_id).sessions.principal(s.account_id, None)
        except Exception: return RedirectResponse("/auth/login", 302)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        q = httpx.QueryParams({"client_id": c.client_id, "redirect_uri": redirect_uri, "scope": G.SCOPE, "state": state,
                               "code_challenge": _s256(verifier), "code_challenge_method": "S256", "allow_signup": "false"})
        resp = RedirectResponse(f"{G.AUTHORIZE_URL}?{q}", 302)
        resp.set_cookie(LINK_COOKIE, seal({"s": state, "v": verifier, "a": str(s.account_id), "t": str(p.tenant),
                                           "h": session_hash(request), "m": mode, "k": "gh", "e": time.time() + LINK_TTL}),
                        max_age=LINK_TTL, **cookie_kw())
        return resp

    @r.get("/auth/github/callback")
    def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
        ip = _client_ip(request)
        if browser.limiter.locked(ip):
            return fail(request, "popup", 429, "Too many attempts", "Wait a few minutes, then try again.", "rate_limited")
        st = unseal(request.cookies.get(LINK_COOKIE))
        mode = "redirect" if (st or {}).get("m") == "redirect" else "popup"
        sh = hashlib.sha256((state or "").encode()).hexdigest()
        now = time.time()
        for k in [k for k, t in used.items() if t < now]: used.pop(k, None)
        bad = (st is None or st.get("k") != "gh" or not state or not _ct_equal(state, str(st.get("s", ""))) or sh in used)
        if not bad:
            try:
                s = browser.session(request)             # GET: no CSRF; the session must be the one that started the flow
                p = browser.mine(s.account_id).sessions.principal(s.account_id, None)
                bad = (str(s.account_id) != st.get("a") or str(p.tenant) != st.get("t")
                       or not _ct_equal(session_hash(request), str(st.get("h", ""))))
            except Exception:
                bad = True
        if bad:
            browser.limiter.record_failure(ip)
            return fail(request, mode, 400, "Your GitHub link expired",
                        "This page is only valid for 10 minutes and only in the browser that started it. Close it and "
                        "choose Continue with GitHub again.", "invalid_state")
        used[sh] = now + LINK_TTL
        if error or not code:
            return fail(request, mode, 400, "GitHub sign-in was cancelled",
                        "GitHub did not grant access. Nothing was changed. Close this window and try again whenever you're ready.", "denied")
        c = cfg()
        if c is None:
            return fail(request, mode, 200, NOT_CONFIGURED, "An operator has not set up the GitHub OAuth App yet.", "not_configured")
        try:
            token = G.exchange_code(http(), c, code, redirect_uri, str(st["v"]))
            login = G.GitHubUser(token, http()).user()["login"]
            G.save_link(svc, str(st["t"]), str(st["a"]), token, login)
        except G.GitHubError as e:
            browser.limiter.record_failure(ip)
            return fail(request, mode, 400 if e.status < 500 else 502, "GitHub did not complete the sign-in",
                        "Nothing was changed. Close this window and try again; if it keeps happening, see the troubleshooting guide.",
                        "exchange_failed")
        svc.audit(str(st["t"]), str(st["a"]), "scm.github_link", "github", {"login": login})
        obs.log(log, logging.INFO, "github account linked")
        if mode == "redirect":
            resp = RedirectResponse("/app?github=ok#connect", 303)
        else:
            resp = HTMLResponse(popup_page(origin, True, "GitHub connected", f"You're signed in to GitHub as {login}. "
                                           "This window closes by itself.", ""), headers={"cache-control": "no-store"})
        resp.delete_cookie(LINK_COOKIE, **cookie_kw())
        return resp

    # ---------------------------------------------------------------- status, repositories, connect, disconnect
    @r.get("/v1/scm/github/status")
    def status(p: Principal = Depends(person)):
        p.require("projects:read")
        link = G.read_link(svc, p.tenant, p.account_id)
        return {"configured": cfg() is not None, "linked": link is not None, "login": link.get("login") if link else None,
                "redirect_uri": redirect_uri}

    @r.get("/v1/scm/github/repos")
    async def repos(q: str = "", page: int = 1, per_page: int = 30, p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gh, _ = user_client(p)
            out = await _in_thread(G.list_repos, gh, q, page, per_page)
        except G.GitHubError as e:
            return refused(e)
        have = {str(x.get("repo", "")).lower() for x in svc.projects(p.tenant)}
        for x in out["repos"]: x["connected"] = x["full_name"].lower() in have
        return out

    @r.get("/v1/scm/github/owners")
    async def owners(p: Principal = Depends(person)):
        p.require("projects:read")
        try:
            gh, _ = user_client(p)
            me = (await _in_thread(gh.user))["login"]
            orgs = await _in_thread(gh.orgs)
        except G.GitHubError as e:
            return refused(e)
        return {"owners": [{"login": me, "kind": "user"}] + [{"login": o, "kind": "org"} for o in orgs if o.lower() != me.lower()]}

    @r.post("/v1/scm/github/connect")
    async def connect(request: Request, p: Principal = Depends(person)):
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        names = data.get("repos")
        p.require("projects:write")
        try:
            gh, token = user_client(p)
            # a private repository stores the token as that connection's own secret, which needs pr:open (owner/admin)
            results = await _in_thread(lambda: G.connect_repos(svc, gh, token, p.tenant, p.sub, p.account_id, names,
                                                               can_store_token="pr:open" in p.scopes))
        except G.GitHubError as e:
            return refused(e)
        except PermissionError:
            return _err("invalid_repo", "That is not an allowed repository name.", field="repos")
        return {"results": results, "connected": sum(1 for x in results if x["ok"])}

    @r.delete("/v1/scm/github")
    async def unlink(p: Principal = Depends(person)):
        """Their own sign-in, so any role may remove it: revoke at GitHub (best effort), delete the stored token and any
        connection secret that holds a copy of the same token (a private repository's connection)."""
        link = G.read_link(svc, p.tenant, p.account_id)
        revoked, removed = False, 0
        if link is not None:
            c = cfg()
            if c is not None: revoked = await _in_thread(G.revoke_grant, http(), c, link["token"])
            try:
                removed = await _in_thread(G.drop_token_copies, svc, p.tenant, p.sub, link["token"])
                G.delete_link(svc, p.tenant, p.account_id)
            except G.GitHubError as e: return refused(e)
            svc.audit(p.tenant, p.sub, "scm.github_unlink", "github", {"login": link.get("login"), "revoked": revoked, "connections": removed})
        return {"revoked": revoked, "connections_cleared": removed}

    # ---------------------------------------------------------------- new project -> new GitHub repository
    @r.post("/v1/scaffold/publish")
    async def publish(request: Request, p: Principal = Depends(person)):
        p.require("projects:write")
        if not publish_limiter.allow(f"{p.tenant}:{p.sub}"): raise HTTPException(429, "too many requests")
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        provider = data.get("provider", "github")
        if provider != "github":
            handler = (publishers or {}).get(provider) if isinstance(provider, str) else None
            if handler is None: return _err("invalid_provider", "'provider' must be github, gitlab or bitbucket.", field="provider")
            return await handler(p, data)
        priv = data.get("private", True)
        owner = data.get("owner")
        if not isinstance(priv, bool): return _err("invalid_private", "'private' must be true or false.", field="private")
        if owner is not None and not isinstance(owner, str): return _err("invalid_owner", "'owner' must be text.", field="owner")
        try:
            name = G.check_repo_name(data.get("repo_name"))
            plan = await _in_thread(lambda: S.plan(data.get("language"), data.get("packages", []), data.get("project_name"),
                                                   registry=_registry(svc), vulns=getattr(svc, "vulns", None)))
            gh, _ = user_client(p)
            out = await _in_thread(lambda: G.publish(gh, plan.files, name, priv, owner or None,
                                                     "Initial project setup generated by Arachne"))
        except S.ScaffoldError as e:
            return JSONResponse(e.body(), e.status)
        except G.GitHubError as e:
            return refused(e)
        svc.audit(p.tenant, p.sub, "scaffold.publish", out["repo"]["full_name"],
                  {"repo": out["repo"]["full_name"], "visibility": out["repo"]["visibility"], "files": out["files"]})
        return JSONResponse({**out, "vulnerability_check": plan.check}, 201)

    return r
