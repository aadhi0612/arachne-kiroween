"""Workbench API + UI (FastAPI). Every /api route requires a validated bearer token and a scope."""
from __future__ import annotations
import json, logging, time
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, Depends, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from .. import obs, webhooks, evidence
from ..auth import AuthError, TokenValidator, bearer_from_header, protected_resource_metadata, Principal, SCOPES
from ..service import CloneCredentialUnavailable, Service, NotApproved, NotFound, PrivateRepoUnsupported, PrUnavailable
from . import web_assets
from .auth_routes import BrowserAuth, auth_router
from .billing_routes import billing_router
from .scaffold_routes import scaffold_router
from .scm_routes import scm_router
from .bitbucket_routes import bitbucket_router
from ..store.item.feedback import ItemFeedback
from .feedback_routes import feedback_router
from .threats_routes import threats_router
from .github_routes import github_router
from .gitlab_routes import gitlab_router
from .token_routes import token_router
from .usage_routes import denied_response, usage_router
from ..metering.entitlements import Denied
from ..secrets import tenant_secret_name, SecretNotFound
from ..store.errors import Busy, ScopeViolation

log = logging.getLogger("remediation.api")
WEB = Path(__file__).parent / "web"
PUBLIC_HTML = WEB / "public" / "index.html"
SIMULATOR_HTML = WEB / "public" / "simulator.html"      # the AR-8 3D field simulator (the previous landing page)
APP_HTML = WEB / "app" / "index.html"
APP_CSS = WEB / "static" / "app.css"
DOCS = (WEB / "docs").resolve()
DOCS_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml"}
MERMAID = WEB / "static" / "vendor" / "mermaid"
MERMAID_FILES = {"mermaid.min.js": "text/javascript", "LICENSE.txt": "text/plain"}
STATIC = (WEB / "static").resolve()
STATIC_TYPES = {".css": "text/css", ".js": "text/javascript", ".txt": "text/plain", ".woff2": "font/woff2", ".webp": "image/webp"}
# HTML must be revalidated on every load (a phone kept an old /app tab for days); assets carry ?v=<content hash>.
HTML_NO_CACHE = {"cache-control": "no-cache, no-store, must-revalidate"}


class ProjectIn(BaseModel):
    name: str
    repo: str
    local_path: str | None = None
    params: dict = {}


class JobIn(BaseModel):
    project_id: str
    idempotency_key: str
    strategy: str = "resolver_agent"
    use_pack: bool = True
    path: str = ""            # the folder inside the repository to fix (a monorepo's service); "" = the root


class DecisionIn(BaseModel):
    approve: bool
    note: str = ""


def create_app(svc: Service, validator: TokenValidator, resource: str, secrets, issuer_public: str = "",
               browser_auth: BrowserAuth | None = None, store=None, pats=None) -> FastAPI:
    """`store` is the storage port Store (remediation.store) the accounts, usage and billing routes bind per request
    (`app.state.store`); None means metering is not configured. The data routes go through `svc` (Service binds the
    caller's tenant scope itself). `pats` (accounts.pats.PatAccess over the storage port, any backend) enables the
    MCP token routes."""
    app = FastAPI(title="Remediation Workbench", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    # landing + app HTML stamped once at startup: shared theme script, ?v=<hash> on every asset, the app's version
    landing_page, app_page, version_doc = (web_assets.landing_html(WEB), web_assets.app_html(WEB),
                                           web_assets.version_json(WEB))
    simulator_page = web_assets.page_html(WEB, "simulator.html")

    @app.middleware("http")
    async def mw(request: Request, call_next):
        rid = request.headers.get("x-request-id") or obs.new_request_id(); obs.request_id.set(rid); t = time.time()
        try: resp = await call_next(request)
        except Exception:
            log.exception("unhandled"); resp = JSONResponse({"error": "internal"}, 500)
        route = request.scope.get("route").path if request.scope.get("route") else "unmatched"
        obs.HTTP_REQS.labels(route, request.method, resp.status_code).inc(); obs.HTTP_LAT.labels(route).observe(time.time() - t)
        resp.headers.setdefault("cache-control", "no-store")         # a route's own policy (HTML no-cache) wins
        resp.headers.update({"x-request-id": rid, "x-content-type-options": "nosniff",
                             "content-security-policy": "default-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
        return resp

    @app.exception_handler(AuthError)
    async def auth_err(request, e: AuthError):
        h = {"WWW-Authenticate": f'Bearer error="{e.error}", resource_metadata="{resource}/.well-known/oauth-protected-resource"'} if e.status == 401 else {}
        return JSONResponse({"error": e.error, "detail": str(e)}, e.status, headers=h)

    @app.exception_handler(Denied)
    async def denied(request, e: Denied):
        return denied_response(e.decision)

    @app.exception_handler(ScopeViolation)
    async def out_of_scope(request, e: ScopeViolation):
        return JSONResponse({"error": "not_found"}, 404)      # never says whether the id exists elsewhere

    @app.exception_handler(PrivateRepoUnsupported)
    async def private_repo(request, e: PrivateRepoUnsupported):
        return JSONResponse({"error": e.code, "detail": str(e)}, 409)

    @app.exception_handler(CloneCredentialUnavailable)
    async def clone_credential_unavailable(request, e: CloneCredentialUnavailable):
        return JSONResponse({"error": "scm_unavailable", "detail": "Could not read the repository's saved token just "
                             "now. Try again in a moment."}, 503)

    @app.exception_handler(PrUnavailable)
    async def pr_unavailable(request, e: PrUnavailable):
        return JSONResponse({"error": "pr_unavailable", "detail": str(e), "patch": True}, 409)

    @app.exception_handler(Busy)
    async def busy(request, e: Busy):
        return JSONResponse({"error": "busy"}, 503, headers={"Retry-After": str(max(int(e.retry_after_s), 1))})

    def authenticate(request: Request) -> Principal:
        """A bearer token when an Authorization header is present (CSRF-exempt, unchanged); otherwise the browser
        session cookie, whose mutating requests must carry the session's x-csrf-token."""
        authz = request.headers.get("authorization")
        if browser_auth is not None and not authz and browser_auth.has_session_cookie(request):
            return browser_auth.principal(request)
        return validator.validate(bearer_from_header(authz))

    def need(*scopes):
        def dep(request: Request) -> Principal:
            p = authenticate(request)
            p.require(*scopes); obs.tenant_ctx.set(p.tenant); return p
        return Depends(dep)

    if browser_auth is not None:
        app.include_router(auth_router(browser_auth))
        if pats is not None:
            app.include_router(token_router(svc.audit, browser_auth, pats))
        app.include_router(scm_router(svc, browser_auth))
        publishers: dict = {}                       # provider -> publish handler for POST /v1/scaffold/publish
        app.include_router(github_router(svc, browser_auth, resource, publishers=publishers))
        app.include_router(gitlab_router(svc, browser_auth, resource, publishers=publishers))
        app.include_router(bitbucket_router(svc, browser_auth, resource, publishers=publishers))
    app.include_router(threats_router(lambda: getattr(svc, "vulns", None)))   # public, no auth: landing "Threat news"
    items = getattr(store, "items", None)                    # public, no auth: landing questions / feedback / ideas
    app.include_router(feedback_router(lambda: ItemFeedback(items) if items is not None else None))
    app.include_router(usage_router(authenticate))
    app.include_router(scaffold_router(authenticate, svc))
    from ..billing import NullProvider
    from ..billing.service import BillingService
    app.include_router(billing_router(getattr(svc, "billing", None) or BillingService(store, NullProvider()),
                                      authenticate, resource))

    # ---- public: health, metadata, UI shell (no data)
    @app.get("/healthz")
    def healthz(): return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        try: svc.ping()
        except Exception: return JSONResponse({"status": "db_unavailable"}, 503)
        try: data = svc.data_status(float(__import__("os").environ.get("SYNC_STALE_HOURS", "48")))
        except Exception: data = {"stale": True, "error": "status unavailable"}
        try: feed = svc.vulns.feed_info()
        except Exception: feed = {"enabled": False}
        return {"status": "ready", "data": data, "feed": feed}      # stale data degrades to a warning, never to 503

    @app.get("/metrics")
    def metrics(): return Response(obs.metrics_text(), media_type="text/plain; version=0.0.4")

    @app.get("/.well-known/oauth-protected-resource")
    def prm(): return protected_resource_metadata(resource, issuer_public or validator.issuer, SCOPES)

    @app.get("/", response_class=HTMLResponse)
    def public_site(): return HTMLResponse(landing_page, headers=HTML_NO_CACHE)

    @app.get("/simulator", response_class=HTMLResponse)
    def simulator(): return HTMLResponse(simulator_page, headers=HTML_NO_CACHE)

    # ---- public docs (static pages generated by scripts/docs_site/build.py; no session, no data)
    @app.get("/docs")
    def docs_root(): return RedirectResponse("/docs/", 308)

    @app.get("/docs/{path:path}")
    def docs_page(path: str):
        """/docs/<page>/ -> that directory's index.html (the same URLs Amplify serves). Confined to web/docs and to
        an extension allowlist; a directory without its trailing slash redirects so relative anchors resolve."""
        f = (DOCS / path).resolve()
        if not f.is_relative_to(DOCS): return JSONResponse({"error": "not_found"}, 404)
        if f.is_dir():
            if path and not path.endswith("/"): return RedirectResponse(f"/docs/{path}/", 308)
            f = f / "index.html"
        mime = DOCS_TYPES.get(f.suffix)
        if mime is None or not f.is_file(): return JSONResponse({"error": "not_found"}, 404)
        return Response(f.read_bytes(), media_type=mime, headers=HTML_NO_CACHE if f.suffix == ".html" else None)

    @app.get("/static/vendor/mermaid/{name}")
    def mermaid_file(name: str):
        """The vendored mermaid build the docs diagrams use (same-origin: the CSP allows scripts from 'self' only)."""
        if name not in MERMAID_FILES: return JSONResponse({"error": "not_found"}, 404)
        return Response((MERMAID / name).read_bytes(), media_type=MERMAID_FILES[name])

    @app.get("/app", response_class=HTMLResponse)
    def app_shell(request: Request):
        """Signed-in work mode: a valid session cookie only (a bearer token has no browser to redirect)."""
        if browser_auth is not None:
            try: browser_auth.session(request)
            except AuthError: return RedirectResponse("/auth/login", 302)
        return HTMLResponse(app_page, headers=HTML_NO_CACHE)

    @app.get("/static/app.css")
    def app_css(): return Response(APP_CSS.read_text(), media_type="text/css")

    @app.get("/static/version.json")
    def deployed_version():
        """The app version this deployment serves; the open /app tab polls it to offer a reload when it changes."""
        return Response(version_doc, media_type="application/json", headers=HTML_NO_CACHE)

    @app.get("/static/{path:path}")
    def static_file(path: str):
        """The public page's other static files (landing CSS/JS, vendored three.js). Confined to web/static and to
        an extension allowlist; JS goes out as text/javascript because nosniff refuses a module of any other type."""
        f = (STATIC / path).resolve()
        mime = STATIC_TYPES.get(f.suffix)
        if mime is None or not f.is_relative_to(STATIC) or not f.is_file():
            return JSONResponse({"error": "not_found"}, 404)
        return Response(f.read_bytes(), media_type=mime,
                        headers={"cache-control": "public, max-age=86400"} if f.suffix in (".woff2", ".webp") else None)

    # ---- projects
    @app.get("/api/projects")
    def projects(p: Principal = need("projects:read")):
        return [{**r, "id": str(r["id"]), "tenant_id": str(r["tenant_id"]), "created_at": str(r["created_at"])} for r in svc.projects(p.tenant)]

    @app.post("/api/projects", status_code=201)
    def add_project(body: ProjectIn, p: Principal = need("projects:write")):
        from ..metering import is_prod
        if body.local_path and is_prod():          # a server path is a dev/test fixture only, never a tenant input
            return JSONResponse({"error": "local_path_refused", "detail": "local_path is only available in development"}, 422)
        svc.check_add_project(p.account_id, p.tenant, body.repo)
        try: pid = svc.add_project(p.tenant, p.sub, body.name, body.repo, body.local_path, body.params, account_id=p.account_id)
        except NotFound: raise HTTPException(404, "organisation not found")
        return {"id": pid}

    @app.post("/api/projects/{pid}/scan")
    def scan(pid: str, p: Principal = need("findings:read", "jobs:submit")):
        try: return svc.find_affected(p.tenant, pid)
        except NotFound: raise HTTPException(404, "project not found")

    @app.post("/api/projects/{pid}/scan/start", status_code=202)
    def scan_start(pid: str, p: Principal = need("findings:read", "jobs:submit")):
        try: return svc.start_scan(p.tenant, pid)
        except NotFound: raise HTTPException(404, "project not found")

    @app.get("/api/projects/{pid}/scan")
    def scan_status(pid: str, p: Principal = need("findings:read")):
        try: return svc.scan_state(p.tenant, pid)
        except NotFound: raise HTTPException(404, "project not found")

    @app.get("/api/projects/{pid}/report.md")
    def scan_report(pid: str, p: Principal = need("findings:read")):
        from fastapi.responses import Response
        try: name, text = svc.scan_report(p.tenant, pid)
        except NotFound: raise HTTPException(404, "project not found")
        except ValueError as e: raise HTTPException(409, str(e))
        return Response(text, media_type="text/markdown; charset=utf-8",
                        headers={"content-disposition": f'attachment; filename="{name}"', "x-content-type-options": "nosniff"})

    @app.get("/api/findings")
    def findings(p: Principal = need("findings:read")):
        return [{**f, "id": str(f["id"]), "tenant_id": str(f["tenant_id"]), "project_id": str(f["project_id"]),
                 "created_at": str(f["created_at"])} for f in svc.findings(p.tenant)]

    # ---- jobs
    @app.post("/api/jobs", status_code=202)
    def submit(body: JobIn, p: Principal = need("jobs:submit")):
        if body.strategy not in ("plain_bump", "resolver", "resolver_agent"): raise HTTPException(422, "bad strategy")
        try: jid, created = svc.submit(p.tenant, body.project_id, p.sub, body.idempotency_key, body.strategy, body.use_pack,
                                       account_id=p.account_id, path=body.path)
        except Denied: raise
        except PermissionError: return JSONResponse({"error": "account_required"}, 403)
        except ValueError as e: raise HTTPException(422, str(e))
        except NotFound: raise HTTPException(404, "project not found")
        except Exception as e:
            if "foreign key" in str(e).lower() or "violates" in str(e).lower(): raise HTTPException(404, "project not found")
            raise
        return {"job_id": jid, "created": created}

    # never shown: timestamps are re-added as strings; the allowance keys (salted identity hashes) and the blob ref are
    # internal to metering and storage
    HIDDEN = ("result", "created_at", "updated_at", "run_after", "locked_until", "email_key", "identity_key", "result_ref")

    def _job_out(j, full=False):
        o = {k: (str(v) if k in ("id", "tenant_id", "project_id", "account_id") and v is not None else v)
             for k, v in j.items() if k not in HIDDEN}
        o["created_at"] = str(j["created_at"])
        if full: o["result"] = j["result"]
        else: o["versions"] = (j.get("result") or {}).get("versions")
        return o

    @app.get("/api/jobs")
    def jobs(p: Principal = need("jobs:read")): return [_job_out(j) for j in svc.jobs(p.tenant)]

    @app.get("/api/jobs/{jid}")
    def job(jid: str, p: Principal = need("jobs:read")):
        j = svc.job(p.tenant, jid)
        if not j: raise HTTPException(404, "job not found")
        o = _job_out(j, True); o["events"] = [{**e, "ts": str(e["ts"])} for e in svc.job_events(p.tenant, jid)]
        o["markdown"] = evidence.render_markdown(j["result"], jid) if j["result"] and "outcome" in j["result"] else None
        return o

    @app.get("/api/jobs/{jid}/patch")
    def job_patch(jid: str, p: Principal = need("jobs:read")):
        """A verified fix as a .patch file (unified diff + `git apply` instructions): the export used whenever a pull
        request cannot be opened (no token, Any Git, provider error)."""
        try: fname, text = svc.job_patch(p.tenant, jid)
        except NotFound: raise HTTPException(404, "job not found")
        except NotApproved as e: raise HTTPException(409, str(e))
        return Response(text, media_type="text/x-diff; charset=utf-8",
                        headers={"content-disposition": f'attachment; filename="{fname}"'})

    @app.get("/api/approvals")
    def approvals(p: Principal = need("jobs:read")):
        return [{k: str(v) for k, v in a.items()} for a in svc.approvals(p.tenant)]

    @app.post("/api/approvals/{jid}/{kind}")
    def decide(jid: str, kind: str, body: DecisionIn, p: Principal = need("approvals:decide")):
        if kind not in ("major_bump", "open_pr"): raise HTTPException(404)
        try: r = svc.decide(p.tenant, jid, kind, body.approve, p.sub, body.note)
        except NotFound: raise HTTPException(404, "no pending approval")
        except Denied: raise
        except PermissionError: return JSONResponse({"error": "account_required"}, 403)
        return {"ok": True, "new_job": r[0] if r else None}

    @app.post("/api/jobs/{jid}/open-pr")
    def open_pr(jid: str, p: Principal = need("pr:open")):
        try: pr = svc.open_pr(p.tenant, jid, p.sub, account_id=p.account_id)
        except NotApproved as e: raise HTTPException(409, str(e))
        except Denied: raise
        except PermissionError: return JSONResponse({"error": "account_required"}, 403)
        except NotFound: raise HTTPException(404, "job not found")
        return {"url": pr.url, "number": pr.number, "created": pr.created}

    # ---- signed webhooks (per-tenant secret from the secret store)
    @app.post("/webhooks/github/{tenant_id}")
    async def gh_webhook(tenant_id: str, request: Request):
        body = await request.body()
        try: secret = secrets.get(tenant_secret_name(tenant_id, "github_webhook")).encode()
        except SecretNotFound: raise HTTPException(401, "unknown tenant")
        if not webhooks.verify(secret, body, request.headers.get("x-hub-signature-256")): raise HTTPException(401, "bad signature")
        delivery = request.headers.get("x-github-delivery")
        if not delivery: raise HTTPException(400, "missing delivery id")
        if not svc.webhook_first_seen(tenant_id, delivery): return {"status": "duplicate_ignored"}      # replay protection
        payload = json.loads(body or b"{}"); event = request.headers.get("x-github-event", "")
        repo = (payload.get("repository") or {}).get("full_name")
        if event in ("push", "repository_vulnerability_alert", "dependabot_alert") and repo:
            proj = svc.project_by_repo(tenant_id, repo)
            pid = proj["id"] if proj else None
            if pid:
                # webhook jobs carry no person: allowed unmetered outside prod, refused (not crashed) in prod
                try: jid, created = svc.submit(tenant_id, str(pid), f"webhook:{event}", f"webhook:{delivery}")
                except PermissionError as e:
                    return {"status": "refused", "reason": e.decision.code if isinstance(e, Denied) else "account_required"}
                except PrivateRepoUnsupported:
                    return {"status": "refused", "reason": "private_repo_unsupported"}
                return {"status": "queued", "job_id": jid}
        return {"status": "ignored", "event": event}

    return app
