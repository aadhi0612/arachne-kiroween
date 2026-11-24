"""Repository connections (any provider) over the existing project rows.

A connection IS a project: `scm_provider` holds the provider and the server-owned `params["scm"]` block holds
{provider, host, repo_id, visibility, token, connected_at}. No new table or item type, so every backend (memory,
DynamoDB, Postgres) stores it and `repo_limit` counts it exactly like any connected repo. The connection id is the
project id.

The token is write-only: it goes to the secret store under remediation/tenants/<tenant>/scm/<project id>
(secrets.scm_secret_name) and only a boolean `token` is kept on the project. Nothing here returns, logs or audits it;
audits carry provider + repository + actor only. Disconnect deletes the secret first, then the project.
"""
from __future__ import annotations

import datetime as dt
import logging

from . import obs
from .scm import registry
from .scm.registry import LABELS, InvalidRepo, RepoRef
from .secrets import SecretNotFound, scm_secret_name
from .service import NotFound, Service
from .store.errors import Unsupported

log = logging.getLogger("remediation.connections")
TOKEN_MIN, TOKEN_MAX = 8, 1024


class ConnectError(ValueError):
    """A refusal with a stable `code`, the field it is about, and a human message (no secret in it, ever)."""
    def __init__(self, code: str, detail: str, field: str | None = None, status: int = 422):
        super().__init__(detail)
        self.code, self.detail, self.field, self.status = code, detail, field, status


def clean_token(token) -> str:
    if not isinstance(token, str):
        raise ConnectError("invalid_token", "The token must be text.", "token")
    t = token.strip()
    if not TOKEN_MIN <= len(t) <= TOKEN_MAX or not t.isascii() or any(c.isspace() or ord(c) < 33 for c in t):
        raise ConnectError("invalid_token", "That does not look like an access token (8-1024 characters, no spaces).", "token")
    return t


def connection_out(svc: Service, p: dict) -> dict:
    """The API view of a project as a connection. Never contains a secret (only whether one is stored)."""
    b = svc.scm_block(p) or {}
    provider = b.get("provider") or p.get("scm_provider") or "github"
    vis = b.get("visibility", "unknown")
    has_token = bool(b.get("token"))
    if not b:
        pr = "operator"           # legacy project: PRs only through the operator's GitHub app/token, if configured
    elif provider in registry.PR_CAPABLE and has_token:
        pr = "enabled"
    else:
        pr = "patch"
    out = {"id": str(p["id"]), "name": p.get("name"), "repo": p.get("repo"), "provider": provider,
           "provider_label": LABELS.get(provider, provider), "host": b.get("host"), "repo_id": b.get("repo_id") or p.get("repo"),
           "visibility": vis, "token": has_token, "pr": pr, "pr_beta": provider in registry.BETA_PR and pr == "enabled",
           "fix_jobs": vis != "private", "legacy": not b, "created_at": str(p.get("created_at"))}
    if b:
        try: out["web_url"] = RepoRef(provider, b["host"], b["repo_id"]).web_url
        except Exception: pass
    return out


def _writer(svc: Service):
    if svc.secret_store is None:
        raise ConnectError("token_storage_unavailable", "Token storage is not configured on this server.", "token", 503)
    return svc.secret_store


def connect(svc: Service, tenant: str, actor: str, account_id, provider, repo, host=None, name=None, token=None, linked_by=None) -> dict:
    if provider not in registry.PROVIDERS:
        raise ConnectError("invalid_provider", "Choose a provider: GitHub, GitLab, Bitbucket, Azure DevOps or Any Git.", "provider")
    if host is not None and not isinstance(host, str) or not isinstance(repo, str):
        raise ConnectError("invalid_repo", "Enter the repository.", "repo")
    if host and provider != "gitlab":
        raise ConnectError("invalid_host", "A self-hosted host is only supported for GitLab.", "host")
    tok = clean_token(token) if token not in (None, "") else None
    try:
        ref = registry.parse(provider, repo, host=host or None)
    except InvalidRepo as e:
        raise ConnectError("invalid_repo", str(e), "host" if host and "host" in str(e).lower() else "repo") from None
    try:
        svc.net().check(ref)                      # DNS: every address public, before any request to the host
    except InvalidRepo as e:
        raise ConnectError("invalid_host", str(e), "host" if provider == "gitlab" and host else "repo") from None
    if tok is not None: _writer(svc)
    svc.check_add_project(account_id, tenant, ref.key)           # repo_limit / membership / frozen org (Denied)
    visibility = svc.net().visibility(ref)
    if visibility == "private" and tok is None:
        raise ConnectError("private_needs_token",
                           f"{ref.repo_id} is private or does not exist. Check the name, or add a token so Arachne can "
                           "open pull requests and to clone the repository for scans and fixes.", "repo")
    display = (name or "").strip()[:100] or ref.repo_id.split("/")[-1]
    if any(ord(c) < 32 for c in display): raise ConnectError("invalid_name", "The display name has control characters.", "name")
    block = {**ref.to_params(), "visibility": visibility, "token": False,
             "connected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    if linked_by and tok is not None: block["linked_by"] = str(linked_by)     # whose sign-in minted the token (renewed before a clone)
    pid = svc.add_project(tenant, actor, display, ref.key, None, {}, account_id=account_id, scm_block=block,
                          provider=ref.provider)
    svc.audit(tenant, actor, "scm.connect", pid, {"provider": ref.provider, "repo": ref.key, "visibility": visibility})
    if tok is not None:
        set_token(svc, tenant, actor, pid, tok, _audit_action="scm.token_set")
    return connection_out(svc, svc._project(tenant, pid))


def list_connections(svc: Service, tenant: str) -> list[dict]:
    return [connection_out(svc, p) for p in svc.projects(tenant)]


def set_token(svc: Service, tenant: str, actor: str, pid: str, token: str, _audit_action="scm.token_rotate") -> dict:
    """Store (create or replace) the connection's token; the project only records that one exists."""
    tok = clean_token(token)
    store = _writer(svc)
    p = svc._project(tenant, pid)                 # NotFound for another tenant's id (scope-bound read)
    b = svc.scm_block(p)
    if not b:
        raise ConnectError("legacy_project", "Reconnect this repository on the Connect page to add a token.", None, 409)
    if b["provider"] not in registry.PR_CAPABLE:
        raise ConnectError("no_pr_api", "Any Git connections have no pull request API, so a token is not used.", "token", 409)
    store.put(scm_secret_name(tenant, str(p["id"])), tok, tags={"tenant": tenant, "purpose": "scm"})
    svc.add_project(tenant, actor, p["name"], p["repo"], p.get("local_path"), p.get("params"), scm_block={**b, "token": True},
                    provider=b["provider"])
    svc.audit(tenant, actor, _audit_action, str(p["id"]), {"provider": b["provider"], "repo": p["repo"]})
    return connection_out(svc, svc._project(tenant, str(p["id"])))


def disconnect(svc: Service, tenant: str, actor: str, pid: str) -> None:
    p = svc._project(tenant, pid)
    b = svc.scm_block(p) or {}
    if b.get("token"):
        try: _writer(svc).delete(scm_secret_name(tenant, str(p["id"])))
        except SecretNotFound: pass
    try:
        removed = svc._tenant(tenant).projects.delete(str(tenant), str(p["id"]))
    except Unsupported as e:
        if b.get("token"):                         # the secret is gone: record that on the project
            svc.add_project(tenant, actor, p["name"], p["repo"], p.get("local_path"), p.get("params"),
                            scm_block={**b, "token": False}, provider=b.get("provider", "github"))
        svc.audit(tenant, actor, "scm.token_delete", str(p["id"]), {"provider": b.get("provider"), "repo": p["repo"]})
        raise ConnectError("connection_in_use", f"{e}. Its token was removed.", None, 409) from None
    if not removed: raise NotFound(pid)
    obs.log(log, logging.INFO, "repository disconnected", provider=b.get("provider", "github"))
    svc.audit(tenant, actor, "scm.disconnect", str(p["id"]), {"provider": b.get("provider", "github"), "repo": p["repo"]})


def limit_message(decision) -> str:
    """A human sentence for an entitlement refusal (the decision's detail is a dict: never send it as the message)."""
    d = getattr(decision, "detail", None)
    if isinstance(d, dict) and d.get("limit") is not None:
        return (f"Your {d.get('plan', 'current')} plan allows {d['limit']} connected repositories and {d.get('used', d['limit'])} "
                "are connected. Disconnect one or upgrade to add more.")
    return "Your plan's repository limit is reached. Disconnect a repository or upgrade."
