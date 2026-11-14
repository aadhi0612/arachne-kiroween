"""Repository connection routes (browser session + CSRF only, like the MCP token routes).

- `POST /v1/scm/connections {provider, repo, host?, name?, token?}` -> 201 connection (projects:write; with a token
  also pr:open, i.e. an owner or admin). Validates shape, host allowlist and DNS (SSRF), honours repo_limit, detects
  public/private anonymously.
- `GET /v1/scm/connections` -> every connected repository with provider, visibility, `token` (a boolean, never the
  value) and PR capability.
- `DELETE /v1/scm/connections/{id}` -> 204; removes the token secret, then the repository (owner/admin).
- `POST /v1/scm/connections/{id}/token {token}` -> replace (rotate) the token (owner/admin).
Request bodies are parsed by hand: FastAPI's own 422 echoes the request body back, which would return a token.
Every refusal is `{error, detail, field}` with a human `detail`; the token never appears in a response, log or audit.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from .. import connections as C
from ..auth import AuthError, Principal
from ..service import NotFound, Service
from .auth_routes import BrowserAuth

MAX_BODY = 8192


def _err(code: str, detail: str, status: int = 422, field: str | None = None) -> JSONResponse:
    return JSONResponse({"error": code, "detail": detail, "field": field}, status)


async def _body(request: Request) -> dict | JSONResponse:
    raw = await request.body()
    if len(raw) > MAX_BODY: return _err("too_large", "The request is too large.", 413)
    try: data = json.loads(raw or b"{}")
    except ValueError: return _err("invalid_json", "The request body is not valid JSON.")
    return data if isinstance(data, dict) else _err("invalid_json", "The request body must be a JSON object.")


def scm_router(svc: Service, browser: BrowserAuth) -> APIRouter:
    r = APIRouter(prefix="/v1/scm/connections")

    def session_person(request: Request) -> Principal:
        if request.headers.get("authorization") or not browser.has_session_cookie(request):
            raise AuthError("a signed-in browser session is required to manage repository connections", 401)
        return browser.principal(request)          # valid session + CSRF on mutations + live membership

    def refused(e: C.ConnectError) -> JSONResponse:
        return _err(e.code, e.detail, e.status, e.field)

    @r.get("")
    def list_(p: Principal = Depends(session_person)):
        p.require("projects:read")
        return C.list_connections(svc, p.tenant)

    @r.post("", status_code=201)
    async def create(request: Request, p: Principal = Depends(session_person)):
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        token = data.get("token")
        p.require("projects:write", *(("pr:open",) if token else ()))
        for k in ("provider", "repo", "host", "name"):
            if data.get(k) is not None and not isinstance(data.get(k), str):
                return _err("invalid_" + k, f"'{k}' must be text.", field=k)
        try:
            out = C.connect(svc, p.tenant, p.sub, p.account_id, data.get("provider"), data.get("repo") or "",
                            host=data.get("host") or None, name=data.get("name"), token=token)
        except C.ConnectError as e:
            return refused(e)
        except NotFound:
            return _err("not_found", "Organisation not found.", 404)
        return JSONResponse(out, 201)

    @r.post("/{cid}/token")
    async def rotate(cid: str, request: Request, p: Principal = Depends(session_person)):
        p.require("projects:write", "pr:open")
        data = await _body(request)
        if isinstance(data, JSONResponse): return data
        try: return C.set_token(svc, p.tenant, p.sub, cid, data.get("token"))
        except C.ConnectError as e: return refused(e)
        except NotFound: return _err("not_found", "That connection no longer exists.", 404)

    @r.delete("/{cid}", status_code=204)
    def delete(cid: str, p: Principal = Depends(session_person)):
        p.require("projects:write", "pr:open")
        try: C.disconnect(svc, p.tenant, p.sub, cid)
        except C.ConnectError as e: return refused(e)
        except NotFound: return _err("not_found", "That connection no longer exists.", 404)
        return Response(status_code=204)

    return r
