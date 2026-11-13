"""MCP personal access token routes (browser session only).

- `POST /v1/mcp-tokens {label}` -> 201 `{id, label, tenant_id, created_at, ..., token}`: `token` is the raw secret, in
  this response only. The token is pinned to the session's organisation (the personal one unless `x-tenant-id` names
  another the person belongs to, exactly as every session request resolves it).
- `GET /v1/mcp-tokens` lists the person's tokens (never a secret). `DELETE /v1/mcp-tokens/{id}` revokes one; another
  person's (or an unknown) id is 404.
- A browser session is required: a bearer credential (JWT or PAT) cannot mint or manage tokens. Mutations need the
  session's `x-csrf-token` (BrowserAuth.session enforces it). Create and revoke are audited by id and label, never
  with the secret.
"""
from __future__ import annotations

import unicodedata

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..accounts.pats import NotAMember, PatAccess, TokenLimit
from ..auth import AuthError, Principal
from .auth_routes import BrowserAuth


class TokenIn(BaseModel):
    label: str = Field(min_length=1, max_length=64)


def _clean_label(s: str) -> str:
    s = s.strip()
    if not s or any(unicodedata.category(ch).startswith("C") for ch in s):
        raise HTTPException(422, "label must be 1-64 printable characters")
    return s


def token_router(audit, browser: BrowserAuth, store: PatAccess) -> APIRouter:
    """`audit` is the store's flat audit callable (tenant_id, actor, action, resource, detail); `store` the PatAccess
    over the storage port (any backend)."""
    r = APIRouter(prefix="/v1/mcp-tokens")

    def session_person(request: Request) -> Principal:
        if request.headers.get("authorization") or not browser.has_session_cookie(request):
            raise AuthError("a signed-in browser session is required to manage MCP tokens", 401)
        return browser.principal(request)          # valid session + CSRF on mutations + live membership

    @r.post("", status_code=201)
    def create(body: TokenIn, p: Principal = Depends(session_person)):
        label = _clean_label(body.label)
        try:
            raw, rec = store.create(p.account_id, p.tenant, label)
        except TokenLimit as e:
            return JSONResponse({"error": "token_limit", "detail": f"at most {e.args[0]} active tokens"}, 409)
        except NotAMember:
            raise AuthError("not a member of that tenant", 403, "insufficient_scope")
        audit(p.tenant, p.sub, "mcp_token.create", rec["id"], {"label": label, "account_id": p.account_id})
        return {**rec, "token": raw}

    @r.get("")
    def list_tokens(p: Principal = Depends(session_person)):
        return store.list(p.account_id)

    @r.delete("/{token_id}", status_code=204)
    def revoke(token_id: str, p: Principal = Depends(session_person)):
        rec = store.revoke(p.account_id, token_id)
        if rec is None:
            raise HTTPException(404, "no such token")
        audit(rec["tenant_id"], p.sub, "mcp_token.revoke", rec["id"], {"label": rec["label"], "account_id": p.account_id})
        return Response(status_code=204)

    return r
