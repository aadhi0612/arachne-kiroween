"""New-project scaffolding routes. Nothing is stored and nothing is pushed anywhere.

- `GET /v1/scaffold/languages` -> `{languages: [{language, label, manifest, name_format}]}`.
- `POST /v1/scaffold {language, project_name?, packages: [{name, version?}]}` -> `{files: [{path, content}], notes, packages, ...}`.
- `POST /v1/scaffold/zip` (same body) -> the same files as one zip download, under `<project>/`.
Same credentials as the other /v1 routes: a browser session (its POSTs carry the CSRF token) or a bearer token, with the
read-only scope `projects:read`. Rate limited per person. An unsupported language is a 422 naming the supported ones;
every refusal is `{error, detail, field}`.
"""
from __future__ import annotations

import json
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from .. import scaffold as S
from ..auth import AuthError, Principal
from .auth_routes import RateLimiter

MAX_BODY = 65536


def scaffold_router(authenticate: Callable[[Request], Principal], svc=None, limiter: RateLimiter | None = None) -> APIRouter:
    r = APIRouter(prefix="/v1/scaffold")
    limiter = limiter or RateLimiter(rate=20, per=60.0)

    def person(request: Request) -> Principal:
        p = authenticate(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        p.require("projects:read")
        if not limiter.allow(f"{p.tenant}:{p.sub}"): raise HTTPException(429, "too many requests")
        return p

    async def body(request: Request) -> dict | JSONResponse:
        raw = await request.body()
        if len(raw) > MAX_BODY: return JSONResponse({"error": "too_large", "detail": "The request is too large.", "field": None}, 413)
        try: data = json.loads(raw or b"{}")
        except ValueError: return JSONResponse({"error": "invalid_json", "detail": "The request body is not valid JSON.", "field": None}, 422)
        if not isinstance(data, dict):
            return JSONResponse({"error": "invalid_json", "detail": "The request body must be a JSON object.", "field": None}, 422)
        return data

    def run(data: dict) -> S.Plan:
        return S.plan(data.get("language"), data.get("packages", []), data.get("project_name"),
                      registry=_registry(svc), vulns=getattr(svc, "vulns", None))

    @r.get("/languages")
    def languages(p: Principal = Depends(person)):
        return {"languages": S.supported(), "max_packages": S.MAX_PACKAGES}

    @r.post("")
    async def generate(request: Request, p: Principal = Depends(person)):
        data = await body(request)
        if isinstance(data, JSONResponse): return data
        try: plan = await _in_thread(run, data)
        except S.ScaffoldError as e: return JSONResponse(e.body(), e.status)
        return plan.to_dict()

    @r.post("/zip")
    async def zipped(request: Request, p: Principal = Depends(person)):
        data = await body(request)
        if isinstance(data, JSONResponse): return data
        try: plan = await _in_thread(run, data)
        except S.ScaffoldError as e: return JSONResponse(e.body(), e.status)
        return Response(S.to_zip(plan), media_type="application/zip",
                        headers={"content-disposition": f'attachment; filename="{plan.project}.zip"'})

    return r


async def _in_thread(fn, *a):
    """Version lookups are blocking network calls: keep them off the event loop."""
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(fn, *a)


class _Chain:
    """The service's registry client first (the mirror serves PyPI and npm only), then the public registries for the rest."""
    def __init__(self, first, fallback): self.first, self.fallback = first, fallback

    def versions(self, eco, name):
        try:
            if self.first is not None: return self.first.versions(eco, name)
        except KeyError:
            pass
        return self.fallback.versions(eco, name)


def _registry(svc):
    from ..registry import MultiRegistry
    return _Chain(getattr(svc, "registry", None), MultiRegistry())
