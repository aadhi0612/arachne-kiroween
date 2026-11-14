"""Shared HTTP plumbing of the connection adapters (GitLab, Bitbucket Cloud, Azure DevOps).

One choke point, `_request`: the adapter's own `authorize(method, rest, body)` (ConnectionGuard rules + the endpoint
allowlist) runs BEFORE any I/O, then the write budget is spent, then the request is sent to `<repo API prefix><rest>`
with retries on 429/5xx (Retry-After honoured, capped) like the GitHub adapter. Redirects are never followed (a token
must not be replayed to another host). The token is fetched per attempt, never logged, and removed from every error
message (`ScmError` carries status + a redacted snippet only)."""
from __future__ import annotations

import logging
import random
import time
from typing import Callable

import httpx

from .guard import ConnectionGuard, GuardViolation

log = logging.getLogger("remediation.scm")


class ScmError(RuntimeError):
    def __init__(self, provider: str, status: int, msg: str):
        super().__init__(f"{provider} {status}: {msg}")
        self.provider, self.status = provider, status


def redact(text: str, *secrets: str) -> str:
    for s in secrets:
        if s and len(s) >= 4:
            text = text.replace(s, "[redacted]")
    return text


class RestAdapter:
    name = "rest"
    label = "SCM"

    def __init__(self, token_provider: Callable[[], str], guard: ConnectionGuard, *, client: httpx.Client | None = None,
                 max_retries: int = 4, sleep=time.sleep, max_wait: float = 60.0):
        if not isinstance(guard, ConnectionGuard):
            raise TypeError("a ConnectionGuard (one repository, write budget) is mandatory")
        if guard.provider != self.name:
            raise TypeError("guard is for another provider")
        self.guard, self.tp = guard, token_provider
        self.c = client or httpx.Client(timeout=30, follow_redirects=False)
        self.max_retries, self.sleep, self.max_wait = max_retries, sleep, max_wait

    # ---- per provider
    @property
    def prefix(self) -> str:                      # the connected repository's own API URL
        raise NotImplementedError

    def auth_headers(self, token: str) -> dict:
        raise NotImplementedError

    def authorize(self, method: str, rest: str, body) -> str:
        raise NotImplementedError

    def default_params(self) -> dict:
        return {}

    # ---- choke point
    def _wait_for(self, r: httpx.Response, attempt: int) -> float | None:
        if r.status_code == 429 or r.status_code >= 500:
            ra = r.headers.get("retry-after")
            if ra:
                try: return float(ra)
                except ValueError: pass
            return min(2 ** attempt, 30) + random.random()
        return None

    def _request(self, method: str, rest: str, *, json=None, data=None, params=None):
        method = method.upper()
        if ".." in rest or "//" in rest or "\\" in rest:
            raise GuardViolation("path traversal")
        kind = self.authorize(method, rest, json if json is not None else data)     # raises BEFORE any I/O
        if kind == "write":
            self.guard.spend_write()
        url = self.prefix + rest
        q = {**self.default_params(), **(params or {})}
        last = None
        for attempt in range(self.max_retries + 1):
            tok = self.tp()
            try:
                r = self.c.request(method, url, headers={**self.auth_headers(tok), "Accept": "application/json"},
                                   json=json, data=data, params=q or None)
            except httpx.HTTPError as e:
                last = ScmError(self.label, 0, redact(f"network error: {type(e).__name__}", tok))
                if attempt == self.max_retries: raise last from None
                self.sleep(min(2 ** attempt, 30)); continue
            wait = self._wait_for(r, attempt)
            if wait is not None:
                if wait > self.max_wait or attempt == self.max_retries:
                    raise ScmError(self.label, r.status_code, f"rate limited / unavailable; would need to wait {wait:.0f}s")
                log.warning("%s backoff %.1fs (status %s)", self.label, wait, r.status_code)
                self.sleep(wait); continue
            if 300 <= r.status_code < 400:
                raise ScmError(self.label, r.status_code, "unexpected redirect (not followed)")
            if r.status_code >= 400:
                raise ScmError(self.label, r.status_code, redact(self._message(r), tok))
            if not r.content:
                return None
            try: return r.json()
            except ValueError: return None
        raise last or ScmError(self.label, 0, "unreachable")

    @staticmethod
    def _message(r: httpx.Response) -> str:
        hint = {401: "the token was rejected (expired or revoked?)",
                403: "the token lacks a permission this needs (check its scopes)",
                404: "not found (or the token cannot see this repository)"}.get(r.status_code, "")
        return (hint + " - " if hint else "") + r.text[:200]
