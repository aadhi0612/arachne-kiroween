---
inclusion: auto
name: api-and-data-model
description: API route conventions, data models, auth patterns, MCP server rules, and job/approval lifecycle. Activate when editing api/app.py, any *_routes.py file, mcp/server.py, auth.py, store/, or queue.py.
---

# API, data model, and job lifecycle

## FastAPI conventions

- All routes use FastAPI dependency injection for auth. Authenticated endpoints declare a `principal: Principal = Depends(require_scope("scope:name"))` parameter. Never check auth inside route body.
- `Principal` is defined in `auth.py`. It carries `tenant_id`, `account_id`, `scopes`.
- Route bodies use Pydantic models. Never use `dict` as a request body.
- Error responses use `{"detail": "..."}` (FastAPI default). Machine-readable codes go in `{"detail": {"code": "...", "message": "..."}}`.
- 402 responses include a quota modal payload: `{"detail": {"code": "quota_exceeded", "allowance": N, "consumed": N}}`.

## Scope reference

| Scope | Used for |
|-------|---------|
| `projects:read` | GET /api/projects, GET /v1/scm/connections |
| `projects:write` | POST /api/projects, POST /v1/scm/connections |
| `findings:read` | GET /api/findings, GET /api/projects/{pid}/scan |
| `jobs:submit` | POST /api/jobs |
| `jobs:read` | GET /api/jobs, GET /api/jobs/{jid}, GET /api/approvals |
| `approvals:decide` | POST /api/approvals/{jid}/{kind} |
| `pr:open` | POST /api/jobs/{jid}/open-pr |
| `usage:admin` | GET /v1/admin/usage/requests, POST /v1/admin/usage/requests/{rid}/decide |
| `mcp:advisories.read` | MCP advisory tools |
| `mcp:repos.read` | MCP repo/job read tools |
| `mcp:fix.submit` | MCP fix_submit tool |
| `mcp:pr.open` | MCP pr_open tool |

## Job lifecycle

```
enqueue()         → status = "queued"
claim()           → status = "running", locked_until = now + lease
  heartbeat()     → renews locked_until every lease/3 seconds
  complete()      → status = "done", result = JSONB
  fail()          → status = "queued" (retry with backoff) or "dead" (max attempts)

Approval kinds:
  POST /api/approvals/{jid}/major_bump   → unblocks major-version bump in resolver
  POST /api/jobs/{jid}/open-pr           → triggers svc.open_pr() (verified jobs only)
```

**Backoff formula** (`queue.py`): `min(600, 5 × 2^(attempt-1))` seconds. Max attempts: configurable, default 3. After max: `status = "dead"`.

**Idempotency**: `enqueue()` uses `ON CONFLICT (tenant_id, idempotency_key) DO NOTHING`. Always generate a stable idempotency key from (project_id, advisory_id, strategy).

## MCP server tool contracts

All tools in `mcp/server.py` follow this pattern:
- Arguments are schema-checked via `TOOLS[name]["inputSchema"]` before dispatch.
- Each tool call is appended to the audit log **before** the action runs.
- Tool results are JSON-serialisable dicts with a consistent shape (see tool definitions in `mcp/server.py`).
- Metered tools (`fix_submit`, `pr_open`) check the usage ledger before running and return 429 on rate-limit and 402 on quota exhaustion.
- Never add a tool that bypasses the usage ledger or the per-person rate limiter.

## Public threats endpoint

`GET /api/public/threats` — unauthenticated, 5-minute memoised. Returns:
```json
{
  "counts": {"total": N, "known_exploited": N, "ecosystems": {...}, "epss_high": N, "epss_threshold": 0.5},
  "latest": [...advisory cards...],
  "news": {"kev_recent": [...], "vendors": [...], "advisories": [...], "fetched_at": "..."},
  "fetched_at": "...",
  "source": "live" | "bundled"
}
```
Never expose per-tenant data from this endpoint. All data must be aggregated/anonymised.

## Store backends

Three backends implement the same port (`store/ports.py`):
- `PostgresStore` — production
- `MemoryStore` — dev/tests (no persistence across restarts)
- `DynamoStore` — alternative prod backend (needs `pytest -m needs_docker` for local tests)

When adding a new store method, implement it on all three backends and add it to the port contract in `store_contract.py`.

## Worker and queue

- `q.reap()` calls `reap_expired_jobs()` stored proc at the start of every `run_once()`. This resets stale locked jobs (locked_until expired). Do not remove this call.
- Worker runs `maybe_sync(interval_hours)` using a Postgres advisory lock to prevent duplicate sync runs across multiple workers.
- In production, `dispatcher.py` dispatches claimed jobs to AWS CodeBuild. The in-process `Worker.run_claimed()` path is used in dev, Lambda, and tests.
- `WORKER_MAX_POLL_SECONDS` (default 60) caps the idle backoff. When fully idle at max poll, the worker calls `db.engine.dispose()` to release Aurora Serverless connections.

## Vanilla JS SPA (api/web/app/)

- No React, no bundler, no build step. The app is committed as `app/index.html`.
- Use `h(tag, attrs, ...kids)` for DOM construction. Never set `innerHTML` on user-controlled data.
- All mutations send `x-csrf-token` header (from cookie, extracted by the global `api()` helper).
- API calls use `credentials: 'same-origin'`. Never use `fetch` directly — always go through `api()`.
- Error handling: all errors funnel through `handleError(e)`. 402 → quota modal. 401 → redirect to login. Never blocking `alert()`.
- Theme: `window.arachneTheme.toggle()`. Key: `arachne-theme`. Never read theme from anywhere else.
- Version polling: every 5 minutes + on `visibilitychange`. Checks `/static/version.json`. Offers "Reload" toast on version change. Do not remove this mechanism.
- MCP token panel: token is shown **exactly once** (on creation). Never show or return the raw secret again.
