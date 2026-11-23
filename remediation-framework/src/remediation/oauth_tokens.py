"""What the per-person "Continue with GitLab" and "Continue with Bitbucket" links share: the stored token pair, the copies
of the access token that private connections hold, and the transparent refresh of an expiring (2 hour) access token.

A link is `{token, refresh, exp, login, expired}`, stored WRITE-ONLY in the secret store under
`remediation/tenants/<tenant>/scm/<provider>-oauth-<hash of the account id>`. It is read only inside the provider's client
and never reaches a response, a log line, an audit record or a URL. `ExpiringLinkClient` holds the whole lifecycle:
refresh before a call when the token is about to expire, once more on a 401, adopt a pair another instance already rotated,
and mark the link `expired` ("reconnect") only when the provider REFUSES the refresh (a transient error keeps it).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time

import httpx

from . import obs
from .github_link import PLACEHOLDERS, OAuthConfig
from .secrets import SecretNotFound, scm_secret_name

log = logging.getLogger("remediation.oauth_tokens")
REFRESH_MARGIN = 90                               # refresh when fewer than this many seconds remain
_REFRESH_LOCK = threading.Lock()


# ---------------------------------------------------------------- configuration (the OAuth application's id and secret)
def load_config(svc, env, provider: str, id_default: str, secret_default: str) -> OAuthConfig | None:
    """None when the feature is off: no secret provider, a missing secret, or the placeholder terraform seeds. The secret
    names come from `<PROVIDER>_OAUTH_CLIENT_ID_SECRET_NAME` / `..._CLIENT_SECRET_SECRET_NAME` or the defaults."""
    store = getattr(svc, "secrets", None)
    if store is None: return None
    up = provider.upper()
    ids = env.get(f"{up}_OAUTH_CLIENT_ID_SECRET_NAME", id_default)
    secret = env.get(f"{up}_OAUTH_CLIENT_SECRET_SECRET_NAME", secret_default)
    try:
        cid, csec = str(store.get(ids)).strip(), str(store.get(secret)).strip()
    except SecretNotFound:
        return None
    except Exception as e:
        obs.log(log, logging.WARNING, f"{provider} oauth config unreadable", error=type(e).__name__)
        return None
    if cid.lower() in PLACEHOLDERS or csec.lower() in PLACEHOLDERS: return None
    if not re.fullmatch(r"[A-Za-z0-9._-]{4,100}", cid): return None
    return OAuthConfig(cid, csec)


# ---------------------------------------------------------------- the stored per-person link
def link_secret_name(provider: str, tenant: str, account_id: str) -> str:
    """Per person and organisation, both from the session; the account id is hashed so its charset never matters."""
    return scm_secret_name(str(tenant), f"{provider}-oauth-" + hashlib.sha256(str(account_id).encode()).hexdigest()[:24])


def save_link(svc, provider: str, tenant: str, account_id: str, link: dict, unavailable) -> None:
    if getattr(svc, "secret_store", None) is None: raise unavailable
    svc.secret_store.put(link_secret_name(provider, tenant, account_id), json.dumps(link),
                         tags={"tenant": tenant, "purpose": f"{provider}-oauth"})


def read_link(svc, provider: str, tenant: str, account_id: str) -> dict | None:
    store = getattr(svc, "secret_store", None)
    if store is None: return None
    try:
        d = json.loads(store.get(link_secret_name(provider, tenant, account_id)))
    except (SecretNotFound, ValueError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("token"), str) and d["token"] else None


def delete_link(svc, provider: str, tenant: str, account_id: str, unavailable) -> None:
    if getattr(svc, "secret_store", None) is None: raise unavailable
    try: svc.secret_store.delete(link_secret_name(provider, tenant, account_id))
    except SecretNotFound: pass


def rotate_token_copies(svc, provider: str, tenant: str, old: str, new: str) -> int:
    """A private repository connected through the provider's sign-in holds its own copy of the access token; when the token
    is refreshed, replace every exact copy of the old one so those connections keep working."""
    store, n = getattr(svc, "secret_store", None), 0
    if store is None: return 0
    for p in svc.projects(tenant):
        b = svc.scm_block(p) or {}
        if not (b.get("token") and b.get("provider") == provider): continue
        name = scm_secret_name(tenant, str(p["id"]))
        try:
            if store.get(name) != old: continue
        except SecretNotFound:
            continue
        store.put(name, new, tags={"tenant": tenant, "purpose": "scm"})
        n += 1
    return n


def token_ok(tok) -> bool:
    return isinstance(tok, str) and 8 <= len(tok) <= 4096 and tok.isascii() and not any(c.isspace() for c in tok)


# ---------------------------------------------------------------- the client base
class ExpiringLinkClient:
    """Subclasses set NAME ("gitlab"), LABEL ("GitLab") and Error (their GitHubError subclass), and implement
    `_refresh_request(refresh_token)` (the provider's token endpoint call) and `_link_from_token(json, login, now, old_refresh)`
    (raises Error or ValueError when the answer is not a usable pair)."""
    NAME = "provider"
    LABEL = "Provider"
    Error = Exception

    def __init__(self, link: dict, http: httpx.Client | None = None, *, cfg=None, redirect_uri: str = "", save=None, reload=None,
                 on_rotate=None, clock=time.time, sleep=time.sleep, base: str = ""):
        self.link, self.cfg, self.redirect_uri = dict(link), cfg, redirect_uri
        self.save, self.reload, self.on_rotate, self.clock, self.sleep, self.base = save, reload, on_rotate, clock, sleep, base
        self.http = http or httpx.Client(timeout=15, follow_redirects=False)

    def __repr__(self): return f"{type(self).__name__}(<redacted>)"

    @property
    def token(self) -> str: return self.link["token"]

    def _unreachable(self):
        return self.Error(f"{self.NAME}_unreachable", f"{self.LABEL} did not answer. Try again in a moment.", 502)

    def _reauth(self):
        return self.Error(f"{self.NAME}_reauth", f"{self.LABEL} no longer accepts the saved sign-in. "
                          f"Choose Continue with {self.LABEL} again.", 409)

    def _mark_expired(self):
        self.link = {**self.link, "expired": True, "refresh": ""}
        if self.save:
            try: self.save(self.link)
            except Exception as e: obs.log(log, logging.WARNING, f"{self.NAME} link save failed", error=type(e).__name__)

    def _fresh(self):
        if self.link.get("expired"): raise self._reauth()
        exp = self.link.get("exp")
        if isinstance(exp, (int, float)) and exp - self.clock() < REFRESH_MARGIN: self._refresh()

    def refresh_if_due(self, margin: float = REFRESH_MARGIN) -> bool:
        """Renew the pair when fewer than `margin` seconds remain (the clone path asks for an hour, so a fix job's
        clone never meets a token about to lapse). True when the link changed (renewed here or adopted)."""
        if self.link.get("expired"): raise self._reauth()
        exp, before = self.link.get("exp"), self.link.get("token")
        if isinstance(exp, (int, float)) and exp - self.clock() < margin: self._refresh(margin)
        return self.link.get("token") != before

    def _refresh(self, margin: float = REFRESH_MARGIN):
        with _REFRESH_LOCK:
            latest = self.reload() if self.reload else None
            if latest and latest.get("expired"):
                self.link = latest; raise self._reauth()
            if latest and latest.get("token") and latest["token"] != self.link["token"]:          # another request rotated it
                self.link = latest
                if latest.get("exp", 0) - self.clock() >= margin: return
            ref = self.link.get("refresh")
            if not ref or self.cfg is None:
                self._mark_expired(); raise self._reauth()
            try:
                r = self._refresh_request(ref)
            except httpx.HTTPError as e:
                obs.log(log, logging.WARNING, f"{self.NAME} token refresh failed", error=type(e).__name__)
                raise self._unreachable() from None
            if r.status_code >= 500 or r.status_code == 429:                  # transient: keep the link, try again later
                raise self._unreachable()
            try:
                new = self._link_from_token(r.json() if r.status_code == 200 else None, self.link.get("login", ""), self.clock(), ref)
            except (self.Error, ValueError):
                obs.log(log, logging.INFO, f"{self.NAME} token refresh refused", status=r.status_code)
                latest = self.reload() if self.reload else None          # another instance may have used the single-use token
                if latest and not latest.get("expired") and latest.get("token") and latest["token"] != self.link["token"]:
                    self.link = latest; return
                self._mark_expired(); raise self._reauth() from None
            old = self.link["token"]
            self.link = new
            if self.save: self.save(new)
            if self.on_rotate:
                try: self.on_rotate(old, new["token"])
                except Exception as e: obs.log(log, logging.WARNING, f"{self.NAME} token copy rotation failed", error=type(e).__name__)

    def _call(self, send):
        """`send()` -> httpx.Response with the CURRENT token: refresh first if due, refresh and retry once on a 401."""
        self._fresh()
        r = send()
        if r.status_code == 401:                         # revoked or expired early: one refresh, one retry
            self._refresh()
            r = send()
            if r.status_code == 401:
                self._mark_expired(); raise self._reauth()
        if r.status_code == 429:
            raise self.Error(f"{self.NAME}_rate_limited", f"{self.LABEL} is rate limiting this sign-in. Wait a minute and try again.", 429)
        return r

    def json(self, r: httpx.Response):
        try: return r.json()
        except ValueError: raise self.Error(f"{self.NAME}_bad_response", f"{self.LABEL} sent an unexpected answer.", 502) from None

    def _refresh_request(self, refresh_token: str) -> httpx.Response: raise NotImplementedError

    def _link_from_token(self, d, login: str, now: float, old_refresh: str) -> dict: raise NotImplementedError
