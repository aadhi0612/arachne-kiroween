"""Usage routes: the caller's own allowance, "request more uses", and the operator queue that grants or declines.

- `GET /v1/usage` and `POST /v1/usage/requests` act only on the authenticated person (session, or a bearer token
  carrying the account claim); there is no account parameter, so nobody can read or file for someone else.
- `/v1/admin/usage/*` needs scope `usage:admin`, taken only from bearer tokens: an organisation role (session) never
  grants it. Grants and declines are audited.
- Entitlement refusals: quota codes are HTTP 402 with the ways forward, everything else is 403 `{"error": code}`.
"""
from __future__ import annotations
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..auth import USAGE_ADMIN, AuthError, Principal
from ..metering.entitlements import QUOTA_CODES, Decision
from ..metering.ledger import NoPendingRequest, RequestPending


class UsageRequestIn(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class UsageDecisionIn(BaseModel):
    granted_qty: int = Field(default=0, ge=0, le=1000)
    decline: bool = False


def denied_response(d: Decision) -> JSONResponse:
    if d.code in QUOTA_CODES:
        resets = d.detail.get("resets_at")
        return JSONResponse({"error": d.code, "resets_at": resets.isoformat() if resets else None,
                             "options": list(d.detail.get("options", ["upgrade", "request_more", "wait"]))}, 402)
    # limits keep their numbers and ways forward; ids (tenant_id) stay out of the body
    return JSONResponse({"error": d.code, **{k: d.detail[k] for k in ("limit", "used", "plan", "feature", "options") if k in d.detail}}, 403)


def usage_router(svc, authenticate: Callable[[Request], Principal]) -> APIRouter:
    r = APIRouter(prefix="/v1")

    def ledger():
        if svc.ledger is None: raise HTTPException(503, "metering is not configured")
        return svc.ledger

    def person(request: Request) -> Principal:
        p = authenticate(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        return p

    def admin(request: Request) -> Principal:
        p = authenticate(request)
        if p.source != "bearer" or USAGE_ADMIN not in p.scopes:
            raise AuthError(f"missing scope: {USAGE_ADMIN}", 403, "insufficient_scope")
        return p

    @r.get("/usage")
    def usage(p: Principal = Depends(person)):
        return ledger().status(p.account_id).to_dict()

    @r.post("/usage/requests", status_code=201)
    def request_more(body: UsageRequestIn, p: Principal = Depends(person)):
        try: rid = ledger().request_more(p.account_id, body.message)
        except RequestPending: return JSONResponse({"error": "request_pending"}, 409)
        svc.db.audit(None, p.sub, "usage.request", rid, {"account_id": p.account_id})
        return {"id": rid, "status": "pending"}

    @r.get("/admin/usage/requests")
    def list_requests(status: str = "pending", p: Principal = Depends(admin)):
        if status not in ("pending", "granted", "declined"): raise HTTPException(422, "bad status")
        return ledger().list_requests(status)

    @r.post("/admin/usage/requests/{rid}/decide")
    def decide(rid: str, body: UsageDecisionIn, p: Principal = Depends(admin)):
        led = ledger()
        req = next((x for x in led.list_requests("pending") if x["id"] == rid), None)
        if req is None: raise HTTPException(404, "no pending request")
        try:
            if body.decline: led.decline(rid, p.sub)
            elif body.granted_qty > 0: led.grant(rid, body.granted_qty, p.sub)
            else: raise HTTPException(422, "granted_qty must be positive unless declining")
        except NoPendingRequest: raise HTTPException(404, "no pending request")
        action = "usage.decline" if body.decline else "usage.grant"
        svc.db.audit(None, p.sub, action, rid, {"account_id": req["account_id"], "granted_qty": 0 if body.decline else body.granted_qty})
        return {"id": rid, "status": "declined" if body.decline else "granted"}

    return r
