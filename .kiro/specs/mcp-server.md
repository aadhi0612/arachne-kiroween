# Spec: MCP Server — Arachne for AI Assistants

## Overview

Arachne exposes a Model Context Protocol (MCP) server (`mcp/server.py`) so AI coding assistants (Claude, Cursor, Windsurf, etc.) can query the vulnerability database, propose fix versions, check job status, and trigger remediation jobs — all within the assistant's context window, without leaving the IDE.

The MCP server runs as a separate process (port 8001 in docker-compose), serving JSON-RPC 2.0 Streamable-HTTP at `POST /mcp`. Protocol version: `2025-06-18`. No batching.

---

## Requirements

### R1 — Authentication (four paths, in order)

1. **PAT**: `arpat_...` prefix → `PatAccess.lookup(hash)` → personal org access.
2. **OAuth JWT (standard)**: `account_id` + `tenant_id` claims → `TokenValidator` + live org membership check.
3. **Plain OIDC/Cognito ID token**: `sub` + `email` only (no `account_id`/`tenant_id`) → `accounts.sign_in` → personal org.
4. **Cognito access token**: no `aud`, but carries `MCP_RESOURCE_SCOPE` → fetch email from `OIDC_USERINFO_URL`.

JWT `aud` must equal `MCP_AUDIENCE`. A token minted for `OAUTH_AUDIENCE` (the Workbench) is rejected with 401.

### R2 — Rate limiting (all enforced before tool dispatch)
- **IP bucket** (pre-auth): prevents enumeration attacks.
- **Per-person bucket**: 60 requests/minute.
- **Per-person action bucket**: 10/hour for `fix_submit` and `pr_open` combined.
- Returns 429 with `Retry-After` header on rate limit.

### R3 — Tool registry (9 tools in `TOOLS` dict)

| Tool | Scope required | Role required | Metered | Purpose |
|------|---------------|---------------|---------|---------|
| `advisories_latest` | `mcp:advisories.read` | `findings:read` | No | Recent high/critical advisories |
| `advisories_search` | `mcp:advisories.read` | `findings:read` | No | Full-text search over advisory summaries + IDs |
| `advisory_explain` | `mcp:advisories.read` | `findings:read` | No | Full advisory detail: description, affected, fixed, EPSS, KEV |
| `repos_affected` | `mcp:repos.read` | `projects:read` | No | Connected repos with a given advisory in installed tree |
| `propose_version` | `mcp:repos.read` | `projects:read` | No | What version the resolver would pick right now |
| `scan_report` | `mcp:repos.read` | `findings:read` | No | Current scan findings for a repo |
| `job_status` | `mcp:repos.read` | `jobs:read` | No | Status + gate results for a job |
| `fix_submit` | `mcp:fix.submit` | `jobs:submit` | **Yes** | Enqueue a fix job |
| `pr_open` | `mcp:pr.open` | `pr:open` | **Yes** | Open the PR for a verified job |

### R4 — Tool dispatch rules
- Arguments are schema-checked against `TOOLS[name]["inputSchema"]` before anything else.
- Each call is appended to the audit log **before** the action runs.
- Advisory text in results is tagged as untrusted data in response metadata.
- All tool execution runs in a threadpool off the event loop.
- Metered tools check the usage ledger first; return 402 on quota exhaustion, 429 on rate limit.

### R5 — Error responses
- JSON-RPC error envelope: `{"jsonrpc":"2.0","id":..,"error":{"code":N,"message":"...","data":{...}}}`.
- Machine-readable `code` for all errors.
- Never include raw exception tracebacks in error responses in production (`PROFILE=prod`).

### R6 — MCP token management (Workbench UI)
- Create: `POST /v1/mcp-tokens` (browser session only). Raw secret returned **exactly once**.
- List: `GET /v1/mcp-tokens` (never returns raw secret, only metadata).
- Revoke: `DELETE /v1/mcp-tokens/{id}` (two-step confirm in the UI).

---

## Completed tasks

- [x] JSON-RPC 2.0 Streamable-HTTP server at `POST /mcp`
- [x] Four auth paths: PAT, OAuth JWT, plain OIDC, Cognito access token
- [x] JWT `aud` enforcement (`MCP_AUDIENCE` vs `OAUTH_AUDIENCE` isolation)
- [x] IP rate limit bucket (pre-auth, enumeration prevention)
- [x] Per-person rate limit bucket (60 req/min)
- [x] Per-person action rate limit bucket (10/hr for fix_submit + pr_open)
- [x] `advisories_latest` tool: recent high/critical advisories with EPSS + KEV flags
- [x] `advisories_search` tool: full-text search over advisory summaries and IDs
- [x] `advisory_explain` tool: full detail including EPSS score and KEV flag
- [x] `repos_affected` tool: tenant-scoped repo lookup
- [x] `propose_version` tool: runs resolver in read-only mode, returns version choice + rationale
- [x] `scan_report` tool: current scan findings with severity ranking
- [x] `job_status` tool: full gate results + outcome + confidence label
- [x] `fix_submit` tool: enqueues job, checks usage ledger, returns job_id
- [x] `pr_open` tool: calls `svc.open_pr()` after verifying job is in `verified` state
- [x] Audit log entry before every tool call
- [x] Advisory text tagged as untrusted in response metadata
- [x] Schema validation on all tool arguments
- [x] MCP token create/list/revoke routes (`token_routes.py`)
- [x] Token shown exactly once on creation (never returned again)
- [x] MCP documentation pages: `mcp-overview.html`, `mcp-install.html`, `mcp-auth.html`, `mcp-tools.html`, `mcp-examples.html`
- [x] Unit tests: `test_mcp_server.py`, `test_api_mcp_e2e.py`
- [x] Auth path tests: `test_mcp_cognito_access_token.py`, `test_mcp_oidc_resolution.py`, `test_mcp_pat.py`

## Roadmap (not in this submission)

- [x] MCP integration run against the live server with an OAuth 2.1 + PKCE token: `tools/list` returns 9 tools and the advisory tools return data. Claude Desktop itself was not used
- [x] `advisories_search` pagination: `cursor` in, `next_cursor` out
- [ ] Streaming tool responses for long-running `fix_submit` status updates
- [x] Health and metrics: the MCP server shares the API host, so `/healthz`, `/readyz` and `/metrics` cover it
- [x] Per-tool analytics: `mcp_tool_calls_total{tool,result}` counts every tool call (billing metering still covers only `fix_submit` and `pr_open`)
