"""POST /api/public/feedback: the landing page's questions, feedback and ideas form. Unauthenticated and write-only:
nothing sent here can be read back over HTTP. The sender's IP is used for rate limiting and is not stored."""
from __future__ import annotations

import logging
import re
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .auth_routes import RateLimiter, _client_ip

log = logging.getLogger("remediation.feedback")
_EMAIL = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")


class FeedbackIn(BaseModel):
    kind: Literal["question", "feedback", "idea"] = "feedback"
    message: str = Field(min_length=1, max_length=2000)
    email: str = Field(default="", max_length=254)
    updates: bool = False
    website: str = Field(default="", max_length=200)        # honeypot: people never see this field


def feedback_router(get_feedback, limiter: RateLimiter | None = None) -> APIRouter:
    """`get_feedback()` returns an ItemFeedback, or None when this deployment has no item store."""
    limiter = limiter or RateLimiter(rate=5, per=3600.0)
    r = APIRouter()

    @r.post("/api/public/feedback", status_code=202)
    def send(body: FeedbackIn, request: Request):
        if not limiter.allow(_client_ip(request)):
            raise HTTPException(429, "too many messages, try again later")
        message, email = body.message.strip(), body.email.strip()
        if not message:
            raise HTTPException(422, "write a message first")
        if email and not _EMAIL.match(email):
            raise HTTPException(422, "that email address does not look right")
        if body.updates and not email:
            raise HTTPException(422, "add an email address to get updates")
        if body.website:
            return {"status": "received"}
        store = get_feedback()
        if store is None:
            return JSONResponse({"error": "unavailable"}, 503)
        if not store.add(body.kind, message, email, body.updates):
            raise HTTPException(429, "we have had a lot of messages today, try again tomorrow")
        log.info("feedback received kind=%s", body.kind)
        return {"status": "received"}

    return r
