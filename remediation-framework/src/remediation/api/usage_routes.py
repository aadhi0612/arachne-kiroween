"""Usage routes: the caller's own allowance, "request more uses", and the operator queue that grants or declines.

- `GET /v1/usage` and `POST /v1/usage/requests` act only on the authenticated person (session, or a bearer token
  carrying the account claim); there is no account parameter, so nobody can read or file for someone else. They use
  the ledger port bound to that person's own scope (`request.app.state.store.bind(PersonScope(account))`).
- `/v1/admin/usage/*` needs scope `usage:admin`, taken only from bearer tokens: an organisation role (session) never
  grants it. Only after that check is the ledger bound to SystemScope. Requests, grants and declines are audited by
  the ledger itself (one event each, on every backend), never again here.
- Entitlement refusals: quota codes are HTTP 402 with the ways forward, everything else is 403 `{"error": code}`.
"""
from __future__ import annotations
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..auth import USAGE_ADMIN, AuthError, Principal
from ..metering.entitlements import Decision, refusal_body
from ..metering.ledger import NoPendingRequest, RequestPending
from ..store.scopes import PersonScope, SystemScope


class UsageRequestIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class UsageDecisionIn(BaseModel):
    granted_qty: int = Field(default=0, ge=0, le=1000)
    decline: bool = False


def denied_response(d: Decision) -> JSONResponse:
    body, status = refusal_body(d)
    return JSONResponse(body, status)


def usage_router(authenticate: Callable[[Request], Principal]) -> APIRouter:
    r = APIRouter(prefix="/v1")

    def store(request: Request):
        s = getattr(request.app.state, "store", None)
        if s is None: raise HTTPException(503, "metering is not configured")
        return s

    def person(request: Request) -> Principal:
        p = authenticate(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        return p

    def admin(request: Request) -> Principal:
        p = authenticate(request)
        if p.source != "bearer" or USAGE_ADMIN not in p.scopes:
            raise AuthError(f"missing scope: {USAGE_ADMIN}", 403, "insufficient_scope")
        return p

    def mine(request: Request, p: Principal):
        return store(request).bind(PersonScope(str(p.account_id))).ledger

    def no_such_person():
        # a credential naming an account the store does not have (deleted, or never existed): not_found, as an
        # out-of-scope id is, never a 500
        return JSONResponse({"error": "not_found"}, 404)

    def system(request: Request):
        return store(request).bind(SystemScope("usage-admin")).ledger

    @r.get("/usage")
    def usage(request: Request, p: Principal = Depends(person)):
        try: return mine(request, p).status(p.account_id).to_dict()
        except LookupError: return no_such_person()

    @r.post("/usage/requests", status_code=201)
    def request_more(request: Request, body: UsageRequestIn, p: Principal = Depends(person)):
        try: rid = mine(request, p).request_more(p.account_id, body.message)
        except RequestPending: return JSONResponse({"error": "request_pending"}, 409)
        except LookupError: return no_such_person()
        return {"id": rid, "status": "pending"}

    @r.get("/admin/usage/requests")
    def list_requests(request: Request, status: str = "pending", p: Principal = Depends(admin)):
        if status not in ("pending", "granted", "declined"): raise HTTPException(422, "bad status")
        return system(request).list_requests(status)

    @r.post("/admin/usage/requests/{rid}/decide")
    def decide(request: Request, rid: str, body: UsageDecisionIn, p: Principal = Depends(admin)):
        led = system(request)
        if not any(x["id"] == rid for x in led.list_requests("pending")): raise HTTPException(404, "no pending request")
        try:
            if body.decline: led.decline(rid, p.sub)
            elif body.granted_qty > 0: led.grant(rid, body.granted_qty, p.sub)
            else: raise HTTPException(422, "granted_qty must be positive unless declining")
        except NoPendingRequest: raise HTTPException(404, "no pending request")
        return {"id": rid, "status": "declined" if body.decline else "granted"}

    return r
