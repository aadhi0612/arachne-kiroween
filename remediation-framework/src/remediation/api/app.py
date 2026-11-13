"""Workbench API + UI (FastAPI). Every /api route requires a validated bearer token and a scope."""
from __future__ import annotations
import json, logging, time
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, Depends, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import text
from .. import obs, webhooks, evidence
from ..auth import AuthError, TokenValidator, bearer_from_header, protected_resource_metadata, Principal, SCOPES
from ..service import Service, NotApproved, NotFound
from .auth_routes import BrowserAuth, auth_router
from .billing_routes import billing_router
from .token_routes import token_router
from .usage_routes import denied_response, usage_router
from ..metering.entitlements import Denied
from ..secrets import tenant_secret_name, SecretNotFound
from ..store.errors import Busy, ScopeViolation

log = logging.getLogger("remediation.api")
WEB = Path(__file__).parent / "web"
PUBLIC_HTML = WEB / "public" / "index.html"
APP_HTML = WEB / "app" / "index.html"
APP_CSS = WEB / "static" / "app.css"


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


class DecisionIn(BaseModel):
    approve: bool
    note: str = ""


def create_app(svc: Service, validator: TokenValidator, resource: str, secrets, issuer_public: str = "",
               browser_auth: BrowserAuth | None = None, store=None) -> FastAPI:
    """`store` is the storage port Store (remediation.store) the accounts, usage and billing routes bind per request
    (`app.state.store`); None means metering is not configured."""
    app = FastAPI(title="Remediation Workbench", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store

    @app.middleware("http")
    async def mw(request: Request, call_next):
        rid = request.headers.get("x-request-id") or obs.new_request_id(); obs.request_id.set(rid); t = time.time()
        try: resp = await call_next(request)
        except Exception:
            log.exception("unhandled"); resp = JSONResponse({"error": "internal"}, 500)
        route = request.scope.get("route").path if request.scope.get("route") else "unmatched"
        obs.HTTP_REQS.labels(route, request.method, resp.status_code).inc(); obs.HTTP_LAT.labels(route).observe(time.time() - t)
        resp.headers.update({"x-request-id": rid, "x-content-type-options": "nosniff", "cache-control": "no-store",
                             "content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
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
        app.include_router(token_router(svc.db, browser_auth))
    app.include_router(usage_router(authenticate))
    from ..billing import NullProvider
    from ..billing.service import BillingService
    app.include_router(billing_router(getattr(svc, "billing", None) or BillingService(store, NullProvider()),
                                      authenticate, resource))

    # ---- public: health, metadata, UI shell (no data)
    @app.get("/healthz")
    def healthz(): return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        try: svc.db.ping()
        except Exception: return JSONResponse({"status": "db_unavailable"}, 503)
        try: data = svc.data_status(float(__import__("os").environ.get("SYNC_STALE_HOURS", "48")))
        except Exception: data = {"stale": True, "error": "status unavailable"}
        return {"status": "ready", "data": data}      # stale data degrades to a warning, never to 503

    @app.get("/metrics")
    def metrics(): return Response(obs.metrics_text(), media_type="text/plain; version=0.0.4")

    @app.get("/.well-known/oauth-protected-resource")
    def prm(): return protected_resource_metadata(resource, issuer_public or validator.issuer, SCOPES)

    @app.get("/", response_class=HTMLResponse)
    def public_site(): return PUBLIC_HTML.read_text()

    @app.get("/app", response_class=HTMLResponse)
    def app_shell(request: Request):
        """Signed-in work mode: a valid session cookie only (a bearer token has no browser to redirect)."""
        if browser_auth is not None:
            try: browser_auth.session(request)
            except AuthError: return RedirectResponse("/auth/login", 302)
        return APP_HTML.read_text()

    @app.get("/static/app.css")
    def app_css(): return Response(APP_CSS.read_text(), media_type="text/css")

    # ---- projects
    @app.get("/api/projects")
    def projects(p: Principal = need("projects:read")):
        return [{**r, "id": str(r["id"]), "tenant_id": str(r["tenant_id"]), "created_at": str(r["created_at"])} for r in svc.db.projects(p.tenant)]

    @app.post("/api/projects", status_code=201)
    def add_project(body: ProjectIn, p: Principal = need("projects:write")):
        svc.check_add_project(p.account_id, p.tenant, body.repo)
        pid = svc.db.add_project(p.tenant, body.name, body.repo, body.local_path, body.params)
        svc.db.audit(p.tenant, p.sub, "project.upsert", pid, {"repo": body.repo}); return {"id": pid}

    @app.post("/api/projects/{pid}/scan")
    def scan(pid: str, p: Principal = need("findings:read", "jobs:submit")):
        try: return svc.find_affected(p.tenant, pid)
        except NotFound: raise HTTPException(404, "project not found")

    @app.get("/api/findings")
    def findings(p: Principal = need("findings:read")):
        with svc.db.tenant(p.tenant) as c:
            rows = c.execute(text("SELECT f.*, pr.name AS project_name FROM findings f JOIN projects pr ON pr.id=f.project_id ORDER BY f.kev DESC, f.epss DESC, f.created_at DESC")).all()
        return [{**dict(r._mapping), "id": str(r.id), "tenant_id": str(r.tenant_id), "project_id": str(r.project_id), "created_at": str(r.created_at)} for r in rows]

    # ---- jobs
    @app.post("/api/jobs", status_code=202)
    def submit(body: JobIn, p: Principal = need("jobs:submit")):
        if body.strategy not in ("plain_bump", "resolver", "resolver_agent"): raise HTTPException(422, "bad strategy")
        try: jid, created = svc.submit(p.tenant, body.project_id, p.sub, body.idempotency_key, body.strategy, body.use_pack,
                                       account_id=p.account_id)
        except Denied: raise
        except PermissionError: return JSONResponse({"error": "account_required"}, 403)
        except Exception as e:
            if "foreign key" in str(e).lower() or "violates" in str(e).lower(): raise HTTPException(404, "project not found")
            raise
        return {"job_id": jid, "created": created}

    def _job_out(j, full=False):
        o = {k: (str(v) if k in ("id", "tenant_id", "project_id") else v) for k, v in j.items() if k not in ("result", "created_at", "updated_at", "run_after", "locked_until")}
        o["created_at"] = str(j["created_at"])
        if full: o["result"] = j["result"]
        else: o["versions"] = (j.get("result") or {}).get("versions")
        return o

    @app.get("/api/jobs")
    def jobs(p: Principal = need("jobs:read")): return [_job_out(j) for j in svc.q.list(p.tenant)]

    @app.get("/api/jobs/{jid}")
    def job(jid: str, p: Principal = need("jobs:read")):
        j = svc.q.get(p.tenant, jid)
        if not j: raise HTTPException(404, "job not found")
        o = _job_out(j, True); o["events"] = [{**e, "ts": str(e["ts"])} for e in svc.q.events(p.tenant, jid)]
        o["markdown"] = evidence.render_markdown(j["result"], jid) if j["result"] and "outcome" in j["result"] else None
        return o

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
        with svc.db.tenant(tenant_id) as c:
            ins = c.execute(text("INSERT INTO webhook_deliveries(tenant_id,delivery_id) VALUES (:t,:d) ON CONFLICT DO NOTHING"), {"t": tenant_id, "d": delivery}).rowcount
        if not ins: return {"status": "duplicate_ignored"}      # replay protection
        payload = json.loads(body or b"{}"); event = request.headers.get("x-github-event", "")
        repo = (payload.get("repository") or {}).get("full_name")
        if event in ("push", "repository_vulnerability_alert", "dependabot_alert") and repo:
            with svc.db.tenant(tenant_id) as c:
                pid = c.execute(text("SELECT id FROM projects WHERE repo=:r"), {"r": repo}).scalar()
            if pid:
                # webhook jobs carry no person: allowed unmetered outside prod, refused (not crashed) in prod
                try: jid, created = svc.submit(tenant_id, str(pid), f"webhook:{event}", f"webhook:{delivery}")
                except PermissionError as e:
                    return {"status": "refused", "reason": e.decision.code if isinstance(e, Denied) else "account_required"}
                return {"status": "queued", "job_id": jid}
        return {"status": "ignored", "event": event}

    return app
