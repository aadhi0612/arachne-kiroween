"""Authenticated MCP server (Streamable-HTTP JSON-RPC subset: initialize, ping, tools/list, tools/call).

Point your own MCP client at `POST <MCP_PUBLIC_URL>/mcp` with `Authorization: Bearer <access token>`; see
docs/mcp-client-setup.md. Every request is authenticated, there is no anonymous access:

- A personal access token (`arpat_...`, created in the web app; accounts/pats.py) is checked FIRST, by prefix: it is
  hashed and read by that hash alone (the PatRepo port, on every backend), never passed to JWT validation; without
  `pats` every `arpat_` bearer is a 401. A live, unrevoked token of a live account resolves to its stored account +
  organisation; its scopes are the MCP tool scopes that the person's CURRENT role in that organisation allows
  (looked up per request, so role changes and removals apply immediately). last_used_at is bumped best effort. Unknown/revoked/malformed => 401 (counts as an IP auth failure).
- The bearer is an OAuth access token from the configured issuer (`TokenValidator`): signature, issuer, expiry and
  `aud` = this MCP resource are checked (a Workbench token does not work here; no token passthrough).
- The token must name a person (`account_id` claim) who is a live member of the token's tenant (`tenant_id` claim).
  The tenant is the only organisation the call can see: every query runs under that tenant's RLS scope.
- A verified token from the configured issuer that carries NEITHER claim (a plain OIDC token, e.g. Cognito: `sub` +
  `email`) is resolved like a web login: `accounts.sign_in(issuer, sub, email, email_verified, name)` (the
  pre-auth-bound AccountRepo; same provider name, so the same identity; first call self-signs-up, an existing verified
  email links), then the person's personal organisation, exactly as a browser session defaults it
  (`SessionRepo.principal(account, None)` bound to that person).
  A token with only one of the two claims is refused as before. Signature/issuer/audience/expiry are checked first.
- A Cognito ACCESS token (no `aud`, no `email`; admitted by the validator via the MCP resource-server scope) has its
  email fetched from the issuer's OIDC UserInfo endpoint with the same bearer (`userinfo` fetcher, injectable). The
  UserInfo `sub` must equal the token's; any failure (network, non-200, malformed, missing/unverified email) is a 401.
  The bearer and the fetched email are used for this request's resolution only; nothing is stored or cached.
- A tool needs its MCP scope in the token AND the person's org role must allow the underlying action (a viewer's token
  with `mcp:fix.submit` is still refused), the same `ROLE_SCOPES` the web UI uses.
- Action tools (`fix_submit`, `pr_open`) go through the same `Service.submit` / `Service.open_pr` as the web API, so
  `Entitlements.can` and the usage ledger apply unchanged (1 PR = 1 use). Refusals are tool results with
  `isError: true` and the web API's body (`{error: quota_exhausted, resets_at, options}`).
- Per-person rate limits (all of a person's tokens share one bucket), plus a tighter bucket for action tools.
- A per-source-IP bucket (the `/auth` convention: `request.client.host`, so run uvicorn with --proxy-headers behind a
  trusted proxy) applies BEFORE any JWT/JWKS work, and repeated auth failures from one IP lock it out for a window,
  so a flood of junk tokens cannot force signature checks / JWKS refetches.
- Request bodies are capped at MCP_MAX_BODY_BYTES (default 256 KiB); larger bodies get 413 before parsing.
- Auth and tool dispatch (JWT/JWKS, DB, git checkouts) run in the threadpool, never on the event loop, so one slow
  call does not stall other requests.
- Arguments are schema-checked (types, sizes, no unknown keys) before the call is appended to the hash-chained
  audit log, so oversized or garbage input is never persisted. MCP audits go to the person's chain `A#<account>`
  (spec 2.7; the tenant id is still recorded); Postgres keeps one global chain.
- Every tool reads and writes through Service (tenant scope of the token's organisation). `advisory_explain` shares
  its advisory-only part through a cache that only SystemScope may write (Ruling 30): project findings are added per
  call and never cached.
"""
from __future__ import annotations
import time
import base64, hashlib, json, logging, os, uuid
from dataclasses import replace
from typing import Callable
import httpx
from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from .. import obs
from ..accounts.pats import PatAccess, looks_like_pat
from ..accounts.store import AccountError
from ..api.auth_routes import RateLimiter, _client_ip, email_verified
from ..auth import AuthError, Principal, TokenValidator, bearer_from_header, protected_resource_metadata
from ..metering.entitlements import Denied, refusal_body
from ..service import CloneCredentialUnavailable, Service, NotApproved, NotFound, PrivateRepoUnsupported
from ..store.errors import Busy, ScopeViolation
from ..store.item.audit import chain_for
from ..store.scopes import PersonScope
from ..vulndb.models import affected_ranges, norm_name, _norm_eco

log = logging.getLogger("remediation.mcp")
PROTOCOL = "2025-06-18"

ADV_READ, REPOS_READ, FIX_SUBMIT, PR_OPEN = "mcp:advisories.read", "mcp:repos.read", "mcp:fix.submit", "mcp:pr.open"
MAX_BODY_BYTES = int(os.environ.get("MCP_MAX_BODY_BYTES", str(256 * 1024)))
_S, _I, _B = {"type": "string"}, {"type": "integer", "minimum": 1, "maximum": 100}, {"type": "boolean"}


def _schema(props: dict, required=()) -> dict:
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


# scope: needed in the token; role: needed in the person's ROLE_SCOPES for the tenant; action: metered + tighter limit
TOOLS = {
    "advisories_latest": {"scope": ADV_READ, "role": "findings:read", "readOnly": True,
                          "description": "Newest advisories in the local database, ordered by (modified, id). Pass next_cursor back as since_cursor to poll for newer ones.",
                          "schema": _schema({"since_cursor": _S, "ecosystem": _S, "limit": _I})},
    "advisories_search": {"scope": ADV_READ, "role": "findings:read", "readOnly": True,
                          "description": "Find advisories by id/alias (CVE, GHSA, OSV id) or by ecosystem+package; with a version, says whether it is affected and which versions fix it.",
                          "schema": _schema({"query": _S, "ecosystem": _S, "package": _S, "version": _S, "limit": _I, "cursor": _S})},
    "advisory_explain": {"scope": ADV_READ, "role": "findings:read", "readOnly": True,
                         "description": "Explain one advisory: impact (KEV/EPSS), affected ranges, fix guidance, references; with project_id, this project's findings for it.",
                         "schema": _schema({"advisory_id": _S, "project_id": _S}, ["advisory_id"])},
    "repos_affected": {"scope": REPOS_READ, "role": "projects:read", "readOnly": True,
                       "description": "Scan your organisation's connected projects for vulnerable dependencies (a few projects per call; page with cursor).",
                       "schema": _schema({"project_id": _S, "kev_only": _B, "cursor": _S, "limit": {"type": "integer", "minimum": 1, "maximum": 5}})},
    "propose_version": {"scope": REPOS_READ, "role": "projects:read", "readOnly": True,
                        "description": "Deterministic lowest-safe-version proposal for one package in a project, with rejected candidates and reasons.",
                        "schema": _schema({"project_id": _S, "package": _S, "path": {"type": "string", "maxLength": 200}}, ["project_id", "package"])},
    "scan_report": {"scope": REPOS_READ, "role": "findings:read", "readOnly": True,
                    "description": "A Markdown remediation report for a project's last finished scan: what is vulnerable per folder, what to update it to and the commands. Changes no code and uses no fix allowance.",
                    "schema": _schema({"project_id": _S}, ["project_id"])},
    "job_status": {"scope": REPOS_READ, "role": "jobs:read", "readOnly": True,
                   "description": "Status, outcome, gates, chosen versions and pending approvals of a fix job.",
                   "schema": _schema({"job_id": _S}, ["job_id"])},
    "fix_submit": {"scope": FIX_SUBMIT, "role": "jobs:submit", "readOnly": False, "action": True,
                   "description": "METERED. Queue a sandboxed fix job for a project (reserves one use of your monthly allowance; released again unless a PR is opened).",
                   "schema": _schema({"project_id": _S, "idempotency_key": {"type": "string", "minLength": 8, "maxLength": 128},
                                        "path": {"type": "string", "maxLength": 200}},
                                     ["project_id", "idempotency_key"])},
    "pr_open": {"scope": PR_OPEN, "role": "pr:open", "readOnly": False, "action": True,
                "description": "METERED (1 PR = 1 use). Open the PR for a VERIFIED job. Review and merge happen on the git platform; Arachne never merges.",
                "schema": _schema({"job_id": _S}, ["job_id"])},
}


UserInfoFetcher = Callable[[str], dict]   # bearer access token -> UserInfo claims; raise on any failure


def http_userinfo(url: str, timeout: float = 5.0) -> UserInfoFetcher:
    """Default UserInfo fetcher: `GET url` with the caller's bearer. No redirects; non-200 / non-JSON raise."""
    def fetch(token: str) -> dict:
        r = httpx.get(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                      timeout=timeout, follow_redirects=False)
        r.raise_for_status()
        return r.json()
    return fetch


class ToolError(Exception):
    def __init__(self, code: str, **detail):
        super().__init__(code); self.body = {"error": code, **detail}


def create_app(svc: Service, validator: TokenValidator, resource: str, *,
               limiter: RateLimiter | None = None, action_limiter: RateLimiter | None = None,
               ip_limiter: RateLimiter | None = None, max_body: int = MAX_BODY_BYTES,
               accounts=None, userinfo: UserInfoFetcher | None = None,
               pats: PatAccess | None = None) -> FastAPI:
    """`accounts` (anything with the AccountRepo `sign_in`, e.g. `store.bind(PreAuthScope()).accounts`) enables
    resolving claim-less OIDC tokens to an account; without it such tokens are refused. The validator must then be
    built with require_tenant=False. `userinfo` fetches the email for tokens that carry `sub` but no `email` (Cognito
    access tokens); without it such tokens are refused. `pats` (accounts.pats.PatAccess over the storage port, any
    backend) resolves `arpat_` personal access tokens; without it they are refused."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    limiter = limiter or RateLimiter(rate=60, per=60.0)               # every request, per person
    action_limiter = action_limiter or RateLimiter(rate=10, per=3600.0)  # fix_submit + pr_open, per person
    # pre-auth, per source IP: every request spends a token; 30 auth failures in 5 min lock the IP for the window
    ip_limiter = ip_limiter or RateLimiter(rate=120, per=60.0, max_failures=30, failure_window=300.0)
    def role_scopes_of(account_id, tenant) -> frozenset:
        """The person's live role scopes in `tenant` (AuthError 403 unless a member), read under that person's scope."""
        try: return svc.storage.bind(PersonScope(str(account_id))).sessions.principal(str(account_id), tenant).scopes
        except ScopeViolation: raise AuthError("not a member of that tenant", 403, "insufficient_scope")

    def personal_org(account_id) -> Principal:
        return svc.storage.bind(PersonScope(str(account_id))).sessions.principal(str(account_id), None)

    @app.get("/healthz")
    def healthz(): return {"status": "ok"}

    @app.get("/.well-known/oauth-protected-resource")
    def prm(): return protected_resource_metadata(resource, validator.issuer, sorted({t["scope"] for t in TOOLS.values()}))

    @app.get("/metrics")
    def metrics(): return Response(obs.metrics_text(), media_type="text/plain; version=0.0.4")

    def reply(id_, result): return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})
    def err(id_, code, msg, status=200, headers=None): return JSONResponse({"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": msg}}, status, headers=headers)
    def tool_err(id_, body): return reply(id_, {"isError": True, "content": [{"type": "text", "text": json.dumps(body, default=str)}]})

    def authenticate(authorization: str | None) -> tuple[Principal, frozenset]:
        """Token -> person -> live membership of the token's tenant. Returns the principal and the person's role scopes."""
        token = bearer_from_header(authorization)
        if looks_like_pat(token): return resolve_pat(token)      # never falls through to JWT validation
        p = validator.validate(token)   # signature, issuer, audience, expiry FIRST
        if p.account_id is None and not p.tenant and accounts is not None:
            return resolve_oidc_person(p, token)
        if p.account_id is None: raise AuthError("token is not tied to an account (no account claim)")
        if not p.tenant: raise AuthError("token has no tenant claim", 403, "insufficient_scope")
        role_scopes = role_scopes_of(p.account_id, p.tenant)                # AuthError 403 unless a member
        return p, role_scopes

    def resolve_pat(token: str) -> tuple[Principal, frozenset]:
        """A personal access token: hash -> equality lookup -> its account + organisation; scopes from the LIVE role."""
        ref = pats.lookup(token) if pats is not None else None   # malformed, unknown, revoked, deleted => None
        if ref is None: raise AuthError("invalid or revoked access token")
        role_scopes = role_scopes_of(ref.account_id, ref.tenant_id)     # AuthError 403 unless still a member
        try: pats.touch(ref)              # best effort: a failed last-used bump never fails the request
        except Exception as e: log.warning("mcp token last_used update failed: %s", type(e).__name__)
        granted = frozenset(t["scope"] for t in TOOLS.values() if t["role"] in role_scopes)
        return Principal(f"account:{ref.account_id}", ref.tenant_id, granted, {"mcp_token_id": ref.token_id},
                         ref.account_id, "pat"), role_scopes

    def identity_claims(p: Principal, token: str) -> dict:
        """sub/email/email_verified/name: from the token, or (no `email` in it) from the issuer's UserInfo endpoint.
        Fails closed: any fetch error or malformed answer is a 401. Nothing is stored."""
        c = p.raw_claims
        if c.get("email"): return c
        if userinfo is None: raise AuthError("token is not tied to an account (no account claim or email)")
        try: u = userinfo(token)
        except Exception as e:
            log.warning("userinfo fetch failed: %s", type(e).__name__)
            raise AuthError("could not resolve the token's identity (userinfo failed)")
        if not isinstance(u, dict) or not isinstance(u.get("email"), str) or not u["email"]:
            raise AuthError("could not resolve the token's identity (userinfo has no email)")
        if str(u.get("sub")) != str(c["sub"]): raise AuthError("userinfo subject does not match the token")
        return {"sub": c["sub"], "email": u["email"], "email_verified": u.get("email_verified"), "name": u["name"] if isinstance(u.get("name"), str) else None}

    def resolve_oidc_person(p: Principal, token: str) -> tuple[Principal, frozenset]:
        """A verified token from our issuer with sub+email but no account/tenant claims: the web login's sign-in
        (same provider name => same identity; self-signup or verified-email linking), then the personal org."""
        c = identity_claims(p, token)
        try:
            acct = accounts.sign_in(validator.issuer, str(c["sub"]), str(c["email"]), email_verified(c), c.get("name"))
        except AccountError as e:
            raise AuthError(f"sign-in refused: {e}")
        sp = personal_org(acct.id)                     # personal organisation, as a browser session defaults it
        return replace(p, tenant=sp.tenant, account_id=acct.id), sp.scopes

    def allowed(t, p, role_scopes): return t["scope"] in p.scopes and t["role"] in role_scopes

    async def read_capped(request: Request) -> bytes | None:
        """The body, or None when it exceeds max_body (checked on Content-Length and again while streaming)."""
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > max_body: return None
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > max_body: return None
        return bytes(buf)

    @app.post("/mcp")
    async def mcp(request: Request):
        ip = _client_ip(request)
        if ip_limiter.locked(ip) or not ip_limiter.allow(ip):        # before any JWT/JWKS work
            obs.MCP_CALLS.labels("other", "rate_limited").inc()
            return JSONResponse({"error": "rate_limited"}, 429, headers={"Retry-After": str(int(ip_limiter.per / ip_limiter.rate) + 1)})
        body = await read_capped(request)
        if body is None: return err(None, -32600, f"request body exceeds {max_body} bytes", 413)
        # auth + dispatch block (JWKS fetch, DB, git checkouts): keep them off the event loop
        return await run_in_threadpool(handle, request.headers.get("authorization"), body, ip)

    def handle(authorization: str | None, body: bytes, ip: str) -> Response:
        try: p, role_scopes = authenticate(authorization)
        except AuthError as e:
            ip_limiter.record_failure(ip)
            h = {"WWW-Authenticate": f'Bearer error="{e.error}", resource_metadata="{resource}/.well-known/oauth-protected-resource"'}
            return JSONResponse({"error": e.error, "detail": str(e)}, e.status, headers=h)
        obs.tenant_ctx.set(p.tenant)
        try: msg = json.loads(body)
        except Exception: return err(None, -32700, "parse error", 400)
        if not isinstance(msg, dict): return err(None, -32600, "invalid request (batches are not supported)", 400)
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if not isinstance(params, dict): return err(mid, -32602, "params must be an object", 400)
        if mid is None and isinstance(method, str) and method.startswith("notifications/"): return Response(status_code=202)
        person = "acct:" + p.account_id
        if not limiter.allow(person):
            label = params.get("name") if method == "tools/call" else method
            obs.MCP_CALLS.labels(label if label in TOOLS or label in ("initialize", "ping", "tools/list") else "other", "rate_limited").inc()
            if method == "tools/call": return tool_err(mid, {"error": "rate_limited", "retry_after_seconds": int(limiter.per / limiter.rate) + 1})
            return err(mid, -32029, "rate_limited", 429, {"Retry-After": str(int(limiter.per / limiter.rate) + 1)})
        if method == "initialize":
            return reply(mid, {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}}, "serverInfo": {"name": "remediation-mcp", "version": "1.1"}})
        if method == "ping": return reply(mid, {})
        if method == "tools/list":
            return reply(mid, {"tools": [{"name": n, "description": t["description"], "inputSchema": t["schema"],
                                          "annotations": {"readOnlyHint": t["readOnly"], "destructiveHint": False}}
                                         for n, t in TOOLS.items() if allowed(t, p, role_scopes)]})
        if method != "tools/call": return err(mid, -32601, "method not found")
        name, args = params.get("name"), params.get("arguments") or {}
        t = TOOLS.get(name)
        if not t: return err(mid, -32602, "unknown tool")
        if not isinstance(args, dict): return tool_err(mid, {"error": "invalid_argument", "detail": "arguments must be an object"})
        if not allowed(t, p, role_scopes):
            obs.MCP_CALLS.labels(name, "denied").inc()
            svc.audit(p.tenant, p.sub, "mcp.denied", name, {"needed": t["scope"], "role_needs": t["role"], "account_id": p.account_id},
                      chain=chain_for(None, p.account_id))
            return err(mid, -32001, f"insufficient_scope: {t['scope']} (and an org role allowing {t['role']})", 403)
        if t.get("action") and not action_limiter.allow(person):
            obs.MCP_CALLS.labels(name, "rate_limited").inc()
            return tool_err(mid, {"error": "rate_limited", "retry_after_seconds": int(action_limiter.per / action_limiter.rate) + 1})
        try: _check_args(t, args)               # validate BEFORE auditing: garbage/oversized input is never persisted
        except ToolError as e: obs.MCP_CALLS.labels(name, "error").inc(); return tool_err(mid, e.body)
        svc.audit(p.tenant, p.sub, "mcp.call", name, {"args": {k: v for k, v in args.items() if k != "token"}, "account_id": p.account_id},
                  chain=chain_for(None, p.account_id))
        try:
            out = _dispatch(svc, p, name, args)
        except ToolError as e: obs.MCP_CALLS.labels(name, "error").inc(); return tool_err(mid, e.body)
        except Denied as e:
            obs.MCP_CALLS.labels(name, "denied").inc()
            return tool_err(mid, refusal_body(e.decision)[0])
        except NotApproved as e:
            obs.MCP_CALLS.labels(name, "not_approved").inc()
            return tool_err(mid, {"error": "not_approved", "detail": str(e)})
        except PermissionError:
            obs.MCP_CALLS.labels(name, "denied").inc()
            return tool_err(mid, {"error": "account_required"})
        except (NotFound, KeyError, ScopeViolation):
            obs.MCP_CALLS.labels(name, "not_found").inc()
            return tool_err(mid, {"error": "not_found"})
        except Busy as e:
            obs.MCP_CALLS.labels(name, "busy").inc()
            return tool_err(mid, {"error": "busy", "retry_after_seconds": max(int(e.retry_after_s), 1)})
        except Exception:
            log.exception("tool failed"); obs.MCP_CALLS.labels(name, "error").inc()
            return tool_err(mid, {"error": "internal_error"})
        obs.MCP_CALLS.labels(name, "ok").inc()
        return reply(mid, {"content": [{"type": "text", "text": json.dumps(out, default=str)}]})

    return app


# ---------------------------------------------------------------- argument handling
def _check_args(t: dict, a: dict):
    props, req = t["schema"]["properties"], t["schema"]["required"]
    missing = [k for k in req if a.get(k) in (None, "")]
    if missing: raise ToolError("invalid_argument", detail=f"missing: {', '.join(missing)}")
    extra = sorted(set(a) - set(props))
    if extra: raise ToolError("invalid_argument", detail=f"unknown: {', '.join(extra)}")
    for k, v in a.items():
        s = props[k]
        ok = {"string": isinstance(v, str), "boolean": isinstance(v, bool),
              "integer": isinstance(v, int) and not isinstance(v, bool)}[s["type"]]
        if ok and s["type"] == "integer": ok = s.get("minimum", v) <= v <= s.get("maximum", v)
        if ok and s["type"] == "string": ok = s.get("minLength", 0) <= len(v) <= s.get("maxLength", 4096)
        if not ok: raise ToolError("invalid_argument", detail=f"bad value for {k}")


def _uuid(v: str) -> str:
    """Ids from the client: anything that is not a UUID cannot exist (and must not reach SQL as a cast error)."""
    try: return str(uuid.UUID(str(v)))
    except ValueError: raise NotFound(v)


def _enc(obj) -> str: return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def _dec(s: str):
    try: return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    except Exception: raise ToolError("invalid_argument", detail="bad cursor")


def _offset(cursor) -> int:
    if not cursor: return 0
    o = _dec(cursor)
    if not isinstance(o, int) or o < 0: raise ToolError("invalid_argument", detail="bad cursor")
    return o


# ---------------------------------------------------------------- advisory helpers (local database only)
def _kev_epss(store, a) -> dict:
    cves = [x for x in [a.id, *a.aliases] if x.startswith("CVE-")]
    return {"kev": any(c in store.kev for c in cves), "epss": max([store.epss.get(c, 0.0) for c in cves] or [0.0])}


def _fixed(af) -> list[str]:
    return sorted({ev["fixed"] for r in af.ranges for ev in r["events"] if "fixed" in ev})


def _brief(store, a) -> dict:
    return {"id": a.id, "aliases": a.aliases, "summary": a.summary, "severity": a.severity, "modified": a.modified or None,
            "ecosystems": sorted({af.ecosystem for af in a.affected}), "packages": sorted({af.name for af in a.affected}),
            **_kev_epss(store, a)}


def _latest(store, a):
    limit = a.get("limit", 20)
    feed = store.feed()
    if a.get("ecosystem"):
        eco = _norm_eco(a["ecosystem"])
        feed = [x for x in feed if any(_norm_eco(af.ecosystem) == eco for af in x.affected)]
    if a.get("since_cursor"):
        c = _dec(a["since_cursor"])
        if not (isinstance(c, list) and len(c) == 2 and all(isinstance(x, str) for x in c)): raise ToolError("invalid_argument", detail="bad cursor")
        page = [x for x in feed if (x.modified, x.id) > tuple(c)][:limit]
        nxt = _enc([page[-1].modified, page[-1].id]) if page else a["since_cursor"]
    else:
        page = feed[-limit:]
        nxt = _enc([page[-1].modified, page[-1].id]) if page else None
    return {"items": [_brief(store, x) for x in page], "next_cursor": nxt}


def _search(store, a):
    limit, off = a.get("limit", 20), _offset(a.get("cursor"))
    if a.get("query"):
        hit = store.get(a["query"])
        advs = [hit] if hit else []
    elif a.get("package"):
        if not a.get("ecosystem"): raise ToolError("invalid_argument", detail="package search needs ecosystem")
        advs = store.by_package(a["ecosystem"], a["package"])
    else:
        raise ToolError("invalid_argument", detail="give query (CVE/GHSA/OSV id) or ecosystem+package")
    items = []
    for adv in advs:
        afs = [af for af in adv.affected if not a.get("package") or
               (_norm_eco(af.ecosystem) == _norm_eco(a["ecosystem"]) and af.name == norm_name(_norm_eco(af.ecosystem), a["package"]))]
        fixed = sorted({v for af in afs for v in _fixed(af)})
        affected = None
        if a.get("version") and afs: affected = any(affected_ranges(af, a["version"]) is not None for af in afs)
        items.append({**_brief(store, adv), "affected": affected, "fixed_versions": fixed,
                      "fix_state": "fixed" if fixed else "no_fix_known"})
    if a.get("version"): items = [i for i in items if i["affected"] is not False]
    page = items[off:off + limit]
    return {"items": page, "next_cursor": _enc(off + limit) if off + limit < len(items) else None}


def _advisory_body(adv) -> dict:
    """The advisory-only part of an explanation (no tenant data, no live KEV/EPSS): what the shared cache holds."""
    affected = [{"ecosystem": af.ecosystem, "package": af.name, "ranges": [r["events"] for r in af.ranges], "fixed_versions": _fixed(af)}
                for af in adv.affected]
    guidance = [f"{x['ecosystem']}/{x['package']}: upgrade to {x['fixed_versions'][0]} or later" if x["fixed_versions"]
                else f"{x['ecosystem']}/{x['package']}: no fixed version known; consider removing, replacing or isolating it"
                for x in affected]
    return {"advisory_id": adv.id, "aliases": adv.aliases, "summary": adv.summary, "details": adv.details[:4000],
            "severity": adv.severity, "affected": affected, "fix_guidance": guidance, "references": adv.references[:20],
            "source": adv.source, "license": adv.license}


def _advisory_version(adv) -> str:
    """What the cached explanation was made from: the advisory's `modified` stamp, else a digest of its content (a
    local advisory without a stamp still invalidates its cache entry when it changes)."""
    if adv.modified: return "m:" + adv.modified
    raw = json.dumps(_advisory_body(adv), sort_keys=True, default=str).encode()
    return "h:" + hashlib.sha256(raw).hexdigest()


def _explain(svc, p, a):
    adv = svc.vulns.get(a["advisory_id"])
    if adv is None: raise NotFound(a["advisory_id"])
    ke = _kev_epss(svc.vulns, adv)
    version = _advisory_version(adv)
    body = svc.cached_explanation(adv.id, version)
    cached = body is not None
    if not cached:
        body = {**_advisory_body(adv), "version": version}
        svc.cache_explanation(adv.id, body)          # system-bound write (Ruling 30); advisory-only body
    impact = (f"Severity {body['severity']}. " + ("Listed in CISA KEV (known exploited). " if ke["kev"] else "Not in CISA KEV. ")
              + f"EPSS {ke['epss']:.3f}.")
    out = {**{k: v for k, v in body.items() if k != "version"}, "impact": impact, **ke,
           "generated_by": "template", "cached": cached}
    if a.get("project_id"):                           # this tenant's findings: per call, never cached
        pid = _uuid(a["project_id"]); svc._project(p.tenant, pid)      # NotFound outside this tenant
        rows = svc.project_findings(p.tenant, pid, [adv.id, *adv.aliases])
        out["project"] = {"project_id": pid, "findings": rows,
                          "note": None if rows else "no recorded finding; run repos_affected for this project to scan it"}
    return out


REPOS_BUDGET_SECONDS = 20


def _repos_affected(svc, p, a):
    if a.get("project_id"):
        projects = [svc._project(p.tenant, _uuid(a["project_id"]))]
        off, limit = 0, 1
    else:
        projects, off, limit = svc.projects(p.tenant), _offset(a.get("cursor")), a.get("limit", 5)
    items, errors, done, slowest, started = [], [], 0, 0.0, time.monotonic()
    for proj in projects[off:off + limit]:
        # Each repository is cloned and scanned in this request, and the gateway gives up at 30s: do not start one that
        # is unlikely to finish in time. The cursor resumes there.
        if done and time.monotonic() - started + slowest > REPOS_BUDGET_SECONDS: break
        began = time.monotonic(); done += 1
        pid = str(proj["id"])
        try: found = svc.find_affected(p.tenant, pid)
        except Exception as e:                                   # one bad repo must not hide the others
            slowest = max(slowest, time.monotonic() - began)
            log.warning("repos_affected scan failed project=%s: %s", pid, type(e).__name__)
            errors.append({"project_id": pid, "repo": proj["repo"], "error": "scan_failed"}); continue
        slowest = max(slowest, time.monotonic() - began)
        items += [{"project_id": pid, "repo": proj["repo"], **f} for f in found if f.get("kev") or not a.get("kev_only")]
    return {"items": items, "errors": errors, "projects_scanned": done,
            "next_cursor": _enc(off + done) if off + done < len(projects) else None}


def _job_status(svc, p, a):
    jid = _uuid(a["job_id"])
    j = svc.job(p.tenant, jid)
    if not j: raise NotFound(jid)
    r = j["result"] or {}
    appr = svc.job_approvals(p.tenant, jid)
    return {"job_id": jid, "project_id": str(j["project_id"]), "status": j["status"], "outcome": r.get("outcome"),
            "confidence": r.get("confidence"), "versions": r.get("versions") or {}, "error": r.get("error"),
            "gates": [{"name": g.get("name"), "status": g.get("status")} for g in r.get("gates", [])],
            "approvals": appr, "needs_approval_for": r.get("needs_approval_for", [])}


def _usage(svc, p):
    return svc.usage(p.account_id)


def _dispatch(svc: Service, p: Principal, name: str, a: dict):
    if name == "advisories_latest": return _latest(svc.vulns, a)
    if name == "advisories_search": return _search(svc.vulns, a)
    if name == "advisory_explain": return _explain(svc, p, a)
    if name == "repos_affected": return _repos_affected(svc, p, a)
    if name == "scan_report":
        try: fname, text = svc.scan_report(p.tenant, _uuid(a["project_id"]))
        except ValueError as e: return {"error": "no_scan", "detail": str(e)}
        return {"filename": fname, "markdown": text}
    if name == "propose_version":
        try: return svc.propose_version(p.tenant, _uuid(a["project_id"]), a["package"], a.get("path", ""))
        except PrivateRepoUnsupported as e: return {"error": e.code, "detail": str(e)}     # same body as the web API's 409
        except CloneCredentialUnavailable: raise Busy(5)
        except RuntimeError as e:          # the repository could not be cloned: a clear answer, not internal_error
            log.warning("propose_version: %s", str(e)[:200])
            return {"error": "scan_failed", "detail": "The repository could not be read. Check that it exists and try again."}
    if name == "job_status": return _job_status(svc, p, a)
    if name == "fix_submit":
        pid = _uuid(a["project_id"]); svc._project(p.tenant, pid)      # not_found BEFORE any reservation
        jid, created = svc.submit(p.tenant, pid, p.sub, a["idempotency_key"], "resolver_agent", account_id=p.account_id, path=a.get("path", ""))
        return {"job_id": jid, "created": created, "usage": _usage(svc, p)}
    if name == "pr_open":
        pr = svc.open_pr(p.tenant, _uuid(a["job_id"]), p.sub, account_id=p.account_id)   # verified + approved enforced inside
        return {"url": pr.url, "number": pr.number, "created": pr.created, "usage": _usage(svc, p)}
    raise ToolError("unknown_tool")
