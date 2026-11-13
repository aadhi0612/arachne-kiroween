"""Billing routes.

- `POST /v1/billing/checkout` and `GET /v1/billing/portal` act on the authenticated person only. With no billing
  provider configured they answer 409 `payments_not_enabled`.
- `POST /webhooks/billing/{provider}`: unauthenticated by session; the provider's signature is the credential. The body
  is capped at 256 KB and the route is rate limited per client. A bad signature or an unstorable event id is 400;
  duplicates are 200; with billing not configured (no provider, or unmetered) the route is 404; any other
  failure is a generic 500 (nothing from the request or the exception is echoed) so the provider retries.
"""
from __future__ import annotations
import logging
from typing import Callable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ..auth import AuthError, Principal
from ..billing import BadSignature, PaymentsNotEnabled
from ..billing.service import BillingService, CheckoutUrls, InvalidEvent, UnknownPlan
from .auth_routes import RateLimiter, _client_ip

log = logging.getLogger(__name__)
MAX_WEBHOOK_BYTES = 256 * 1024


class CheckoutIn(BaseModel):
    plan_code: str = Field(min_length=1, max_length=64)


async def _read_capped(request: Request, limit: int) -> bytes | None:
    """The raw body, or None when it exceeds `limit` (checked on the declared length and while streaming)."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit): return None
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit: return None
    return bytes(buf)


def billing_router(billing: BillingService, authenticate: Callable[[Request], Principal], public_url: str,
                   limiter: RateLimiter | None = None) -> APIRouter:
    r = APIRouter()
    limiter = limiter or RateLimiter(rate=120)
    base = public_url.rstrip("/")

    def person(request: Request) -> Principal:
        p = authenticate(request)
        if not p.account_id: raise AuthError("this credential carries no person", 403, "account_required")
        return p

    off = JSONResponse({"error": "payments_not_enabled"}, 409)

    @r.post("/v1/billing/checkout")
    def checkout(body: CheckoutIn, p: Principal = Depends(person)):
        if not billing.enabled: return off
        try: s = billing.checkout(p.account_id, body.plan_code, CheckoutUrls(f"{base}/app/?billing=success", f"{base}/app/?billing=cancel"))
        except PaymentsNotEnabled: return off
        except UnknownPlan: raise HTTPException(422, "unknown plan")
        return {"url": s.url, "id": s.id}

    @r.get("/v1/billing/portal")
    def portal(p: Principal = Depends(person)):
        if not billing.enabled: return off
        try: return {"url": billing.portal(p.account_id, f"{base}/app/")}
        except PaymentsNotEnabled: return off

    @r.post("/webhooks/billing/{provider}")
    async def webhook(provider: str, request: Request):
        if provider != billing.provider.name or not billing.enabled: raise HTTPException(404, "unknown provider")
        body = await _read_capped(request, MAX_WEBHOOK_BYTES)
        if body is None: return JSONResponse({"error": "payload_too_large"}, 413)
        # after the cheap rejects, before any real work (signature check, database)
        if not limiter.allow(_client_ip(request)): raise HTTPException(429, "too many requests")
        try:
            event = billing.provider.parse_webhook(dict(request.headers), body)
        except BadSignature:
            return JSONResponse({"error": "bad_signature"}, 400)
        except Exception:
            log.exception("billing webhook parse failed"); return JSONResponse({"error": "internal"}, 500)
        try:
            await run_in_threadpool(billing.apply_event, event)      # blocking DB work stays off the event loop
        except InvalidEvent:
            return JSONResponse({"error": "invalid_event"}, 400)     # permanent: a retry could never succeed
        except Exception:
            log.exception("billing event apply failed"); return JSONResponse({"error": "internal"}, 500)
        return {"status": "ok"}

    return r
