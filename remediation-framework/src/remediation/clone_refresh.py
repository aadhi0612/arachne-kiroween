"""Renew an expiring GitLab/Bitbucket sign-in BEFORE a private clone, so a scan or fix job never meets a token about to
lapse. The connection block records `linked_by` (the person whose sign-in minted its token); that person's stored link
holds the refresh token. GitHub tokens (OAuth app or personal) do not expire here, so nothing is done for them."""
from __future__ import annotations

import os

import httpx

from . import oauth_tokens as T

HORIZON = 3600          # a clone started now must find at least an hour of life left in the token


def make_refresher(svc, env=os.environ, public_url: str = "", http: httpx.Client | None = None):
    """-> refresh(tenant, project): None. Raises ScmReauthRequired (the person must sign in again) or
    CloneCredentialUnavailable (provider unreachable, retried)."""
    from . import bitbucket_link as BB
    from . import gitlab_link as GL
    from .service import CloneCredentialUnavailable, ScmReauthRequired
    origin = public_url.rstrip("/")
    mods = {"gitlab": (GL, GL.GitLabUser), "bitbucket": (BB, BB.BitbucketUser)}
    client = http or httpx.Client(timeout=15, follow_redirects=False)

    def refresh(tenant: str, project: dict) -> None:
        b = svc.scm_block(project) or {}
        prov, acct = b.get("provider"), b.get("linked_by")
        if prov not in mods or not acct or not b.get("token"): return
        mod, cls = mods[prov]
        label = {"gitlab": "GitLab", "bitbucket": "Bitbucket"}[prov]
        link = T.read_link(svc, prov, str(tenant), str(acct))
        if link is None or link.get("expired"):
            raise ScmReauthRequired(f"Your {label} sign-in expired. Choose Continue with {label} again.")
        cfg = mod.load_config(svc, env)
        if cfg is None: return                       # sign-in not configured here: nothing to renew with
        c = cls(link, client, cfg=cfg, redirect_uri=f"{origin}/auth/{prov}/callback",
                save=lambda d: T.save_link(svc, prov, str(tenant), str(acct), d, CloneCredentialUnavailable("token storage off")),
                reload=lambda: T.read_link(svc, prov, str(tenant), str(acct)),
                on_rotate=lambda old, new: T.rotate_token_copies(svc, prov, str(tenant), old, new))
        try:
            c.refresh_if_due(HORIZON)
        except Exception as e:
            code = str(getattr(e, "code", ""))
            if code.endswith("reauth"):
                raise ScmReauthRequired(f"{label} no longer accepts the saved sign-in. Choose Continue with {label} again.") from None
            raise CloneCredentialUnavailable(f"{label} token renewal failed ({code or type(e).__name__})") from None

    return refresh
