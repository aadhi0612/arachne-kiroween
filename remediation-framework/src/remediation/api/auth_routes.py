"""Browser login: OIDC authorization-code flow with PKCE (S256), server-side sessions, CSRF.

- `GET /auth/login` makes state, nonce and a PKCE verifier and keeps them in a short-lived (STATE_TTL) `__Host-oidc`
  cookie sealed with AES-256-GCM under a server key: tamper-proof and unreadable by the client, no table needed.
  The cookie is SameSite=Lax because the IdP -> callback hop is a top-level cross-site GET.
- `GET /auth/callback` checks state (constant time) against that cookie, exchanges the code (with the verifier) at
  the IdP, verifies the ID token (JWKS signature, ALGS allowlist, iss, aud/azp, exp, iat, nonce), signs the person in
  through the AccountRepo port, creates a session and sets `__Host-sid` (HttpOnly, Secure, SameSite=Lax, Path=/; the
  raw id only ever lives in the cookie, the store keeps its SHA-256). Every failure is a 400 and clears the state cookie.
- Storage: `BrowserAuth.store` is a `remediation.store` Store. Sign-in, session lookup and revocation bind the
  pre-auth scope (the person is not known yet); everything after that binds the signed-in person's own scope.
- Account-takeover guard: email_verified is passed as True only when the ID token asserts it (boolean true or the
  string "true"); otherwise sign-in is refused. For GitHub federation through the real IdP (Cognito), the IdP must be
  configured to assert email_verified only for emails GitHub reports as verified.
- `POST /auth/logout` revokes the session server-side. `GET /auth/me` returns the account, its memberships and usage;
  the session's CSRF token is returned in the `x-csrf-token` response header (body shape stays fixed) and must be
  sent back in `x-csrf-token` on every mutating cookie-authenticated request.
- `/auth/*` is rate limited per client IP (in-process token bucket, 20/min); repeated callback failures from an IP
  lock its callbacks for a window. The IP is `request.client.host`: run uvicorn with --proxy-headers behind a trusted
  proxy. The counters are per process (not shared across replicas).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from ..accounts.sessions import Session
from ..accounts.store import AccountError, SignInRefused
from ..auth import ALGS, AuthError, Principal, TokenValidator
from ..store.scopes import PersonScope, PreAuthScope
from .login_error import login_failure

SESSION_COOKIE = "__Host-sid"
STATE_COOKIE = "__Host-oidc"
STATE_TTL = 600
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_STATE_AAD = b"oidc-login-state"


class CallbackError(Exception):
    pass


def cookie_secure_from_env(env=os.environ) -> bool:
    """Secure cookies unless COOKIE_SECURE=0 (plain-http local dev and tests only)."""
    return env.get("COOKIE_SECURE", "1") != "0"


def email_verified(claims: dict) -> bool:
    v = claims.get("email_verified")
    return v is True or v == "true"


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class RateLimiter:
    """Per-key token bucket (`rate` requests per `per` seconds) plus a callback-failure counter: `max_failures`
    failures within `failure_window` seconds lock that key's callbacks until the window passes."""

    def __init__(self, rate: int = 20, per: float = 60.0, max_failures: int = 5, failure_window: float = 900.0,
                 clock: Callable[[], float] = time.monotonic, max_keys: int = 100_000):
        self.rate, self.per, self.max_failures, self.failure_window = rate, per, max_failures, failure_window
        self.clock, self.max_keys = clock, max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        with self._lock:
            now = self.clock()
            if len(self._buckets) >= self.max_keys:
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < self.per}
            tokens, last = self._buckets.get(key, (float(self.rate), now))
            tokens = min(float(self.rate), tokens + (now - last) * self.rate / self.per)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1, now)
            return True

    def _recent(self, key: str, now: float) -> list[float]:
        return [t for t in self._failures.get(key, []) if now - t < self.failure_window]

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            if len(self._failures) >= self.max_keys:
                self._failures = {k: v for k, v in self._failures.items() if self._recent(k, now)}
            self._failures[key] = self._recent(key, now) + [now]

    def locked(self, key: str) -> bool:
        with self._lock:
            now = self.clock()
            recent = self._recent(key, now)
            if recent: self._failures[key] = recent
            else: self._failures.pop(key, None)
            return len(recent) >= self.max_failures


@dataclass
class OIDCClient:
    issuer: str
    client_id: str
    authorize_url: str
    token_url: str
    redirect_uri: str
    http: object                      # httpx.Client-compatible (post)
    jwks: dict | None = None
    jwks_uri: str | None = None
    client_secret: str | None = None
    scope: str = "openid email profile"
    leeway: int = 10

    def __post_init__(self):
        self._keys = TokenValidator(self.issuer, self.client_id, jwks_uri=self.jwks_uri, jwks=self.jwks)

    def authorization_url(self, state: str, nonce: str, code_challenge: str) -> str:
        q = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri, "scope": self.scope,
             "state": state, "nonce": nonce, "code_challenge": code_challenge, "code_challenge_method": "S256"}
        return self.authorize_url + ("&" if "?" in self.authorize_url else "?") + urlencode(q)

    def exchange(self, code: str, verifier: str) -> str:
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.client_id, "code_verifier": verifier}
        try:
            r = self.http.post(self.token_url, data=data,
                               auth=(self.client_id, self.client_secret) if self.client_secret else None)
            body = r.json() if r.status_code == 200 else {}
        except Exception as e:  # transport or JSON errors from the IdP are a failed login, not a 500
            raise CallbackError(f"token exchange failed: {type(e).__name__}")
        if not isinstance(body, dict) or not isinstance(body.get("id_token"), str):
            raise CallbackError("token exchange refused")
        return body["id_token"]

    def verify_id_token(self, token: str, nonce: str) -> dict:
        try:
            claims = jwt.decode(token, self._keys.signing_key(token), algorithms=ALGS, audience=self.client_id,
                                issuer=self.issuer, leeway=self.leeway,
                                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
        except (AuthError, jwt.PyJWTError) as e:
            raise CallbackError(f"invalid id token: {type(e).__name__}")
        azp, aud = claims.get("azp"), claims["aud"]
        if azp is not None and azp != self.client_id:
            raise CallbackError("id token azp mismatch")
        if isinstance(aud, list) and len(aud) > 1 and azp is None:
            raise CallbackError("id token has several audiences and no azp")
        if not _ct_equal(str(claims["nonce"]), nonce):
            raise CallbackError("id token nonce mismatch")
        return claims


@dataclass
class BrowserAuth:
    oidc: OIDCClient
    store: object                     # remediation.store Store (accounts, sessions, ledger ports)
    state_key: bytes                  # 32 bytes, AES-256-GCM key for the login-state cookie
    cookie_secure: bool = True
    limiter: RateLimiter = field(default_factory=RateLimiter)
    provider: str | None = None       # identity provider name for sign-in; defaults to the issuer
    after_login: str = "/app"
    metered: bool = False             # metering configured: fills /auth/me "usage"
    verify_url: str | None = None     # where an unverified person enters / resends the email code (OIDC_VERIFY_URL)

    def __post_init__(self):
        if len(self.state_key) != 32:
            raise ValueError("state_key must be 32 bytes")
        self._aead = AESGCM(self.state_key)

    # ---- ports, each bound to the narrowest scope
    def preauth(self):
        return self.store.bind(PreAuthScope())

    def mine(self, account_id: str):
        return self.store.bind(PersonScope(str(account_id)))

    @property
    def session_ttl(self) -> int:
        return self.preauth().sessions.ttl_seconds

    # ---- login-state cookie
    def seal(self, data: dict) -> str:
        iv = secrets.token_bytes(12)
        return base64.urlsafe_b64encode(iv + self._aead.encrypt(iv, json.dumps(data).encode(), _STATE_AAD)).decode()

    def unseal(self, value: str | None) -> dict | None:
        if not value:
            return None
        try:
            raw = base64.urlsafe_b64decode(value.encode())
            data = json.loads(self._aead.decrypt(raw[:12], raw[12:], _STATE_AAD))
        except Exception:  # any decode/auth failure means "no valid state"
            return None
        return data if isinstance(data, dict) and data.get("e", 0) > time.time() else None

    def _cookie_kw(self) -> dict:
        return {"httponly": True, "secure": self.cookie_secure, "samesite": "lax", "path": "/"}

    # ---- session authentication (used by need() and the /auth routes)
    def has_session_cookie(self, request: Request) -> bool:
        return SESSION_COOKIE in request.cookies

    def session(self, request: Request) -> Session:
        raw = request.cookies.get(SESSION_COOKIE)
        s = self.preauth().sessions.lookup(raw) if raw else None
        if s is None:
            raise AuthError("no valid session")
        if request.method not in SAFE_METHODS and not _ct_equal(request.headers.get("x-csrf-token", ""), s.csrf_token):
            raise AuthError("missing or invalid CSRF token", 403, "invalid_csrf_token")
        return s

    def principal(self, request: Request) -> Principal:
        s = self.session(request)
        return self.mine(s.account_id).sessions.principal(s.account_id, request.headers.get("x-tenant-id"))


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def auth_router(b: BrowserAuth) -> APIRouter:
    def rate_limit(request: Request):
        if not b.limiter.allow(_client_ip(request)):
            raise HTTPException(429, "too many requests")

    r = APIRouter(prefix="/auth", dependencies=[Depends(rate_limit)])

    @r.get("/login")
    def login():
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        resp = RedirectResponse(b.oidc.authorization_url(state, nonce, _s256(verifier)), 302)
        resp.set_cookie(STATE_COOKIE, b.seal({"s": state, "n": nonce, "v": verifier, "e": time.time() + STATE_TTL}),
                        max_age=STATE_TTL, **b._cookie_kw())
        return resp

    def _fail(request: Request, status: int, detail: str):
        """The callback's refusal: same status; JSON for API clients, a branded explanation page for browsers."""
        resp = login_failure(request, status, detail, b.verify_url)
        resp.delete_cookie(STATE_COOKIE, **b._cookie_kw())
        return resp

    @r.get("/callback")
    def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
        ip = _client_ip(request)
        if b.limiter.locked(ip):
            return _fail(request, 429, "too many failed logins, try again later")
        try:
            st = b.unseal(request.cookies.get(STATE_COOKIE))
            if st is None or not state or not _ct_equal(state, str(st.get("s", ""))):
                raise CallbackError("invalid or expired login state")
            if error or not code:
                raise CallbackError("authorization was not granted")
            claims = b.oidc.verify_id_token(b.oidc.exchange(code, str(st["v"])), str(st["n"]))
        except CallbackError as e:
            b.limiter.record_failure(ip)
            return _fail(request, 400, str(e))
        try:
            acct = b.preauth().accounts.sign_in(b.provider or b.oidc.issuer, str(claims["sub"]),
                                                str(claims.get("email") or ""), email_verified(claims), claims.get("name"))
        except SignInRefused as e:
            return _fail(request, 403, str(e))
        raw, _ = b.mine(acct.id).sessions.create(acct.id)
        resp = RedirectResponse(b.after_login, 303)
        resp.delete_cookie(STATE_COOKIE, **b._cookie_kw())
        resp.set_cookie(SESSION_COOKIE, raw, max_age=max(b.session_ttl, 0), **b._cookie_kw())
        return resp

    @r.post("/logout", status_code=204)
    def logout(request: Request):
        b.session(request)                      # valid session + CSRF required
        b.preauth().sessions.revoke(request.cookies[SESSION_COOKIE])
        resp = Response(status_code=204)
        resp.delete_cookie(SESSION_COOKIE, **b._cookie_kw())
        return resp

    @r.get("/me")
    def me(request: Request, response: Response):
        s = b.session(request)
        mine = b.mine(s.account_id)
        try:
            acct = mine.accounts.get(s.account_id)
        except AccountError:
            raise AuthError("no valid session")
        response.headers["x-csrf-token"] = s.csrf_token
        return {"account": {"id": acct.id, "email": acct.email, "display_name": acct.display_name},
                "memberships": mine.sessions.memberships(acct.id),
                "usage": mine.ledger.status(acct.id).to_dict() if b.metered else None}

    return r
