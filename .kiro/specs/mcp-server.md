# Spec: MCP Server — Arachne for AI Assistants

## Overview

Arachne exposes a Model Context Protocol (MCP) server so that AI coding assistants (Claude, Cursor, etc.) can query the vulnerability database, propose fix versions, and trigger remediation jobs — all within the assistant's context window, without leaving the IDE.

## Requirements

### R1 — Authentication
- MCP requests must carry an OAuth 2.1 bearer token with `aud=MCP`.
- A token minted for the Workbench (different `aud`) must be rejected with 401.
- Scopes are enforced per tool.

### R2 — Tools

| Tool | Input | Output |
|---|---|---|
| `advisories_latest` | `limit`, `ecosystem?` | List of recent high/critical advisories |
| `advisories_search` | `query`, `ecosystem?` | Full-text search over advisory summaries and IDs |
| `advisory_explain` | `id` | Detailed advisory: description, affected versions, fixed version, EPSS, KEV flag |
| `repos_affected` | `advisory_id` | List of connected repos that have this advisory in their installed tree |
| `propose_version` | `package`, `ecosystem`, `current_version` | Lowest safe version the resolver would pick |
| `job_status` | `job_id` | Current status and gate results for a running or completed job |
| `fix_submit` | `repo_id`, `advisory_id` | Enqueue a fix job (requires approval scope) |
| `pr_open` | `job_id` | Open the PR for a verified job (requires approval scope; human approval still required in the UI) |

### R3 — Response format
- All tools return structured JSON matching the documented schema.
- Errors use the MCP error envelope with a machine-readable `code` and human-readable `message`.
- Advisory text is marked as untrusted data in the MCP response metadata.

### R4 — Rate limiting
- Per-tenant, per-tool rate limits enforced at the API layer.
- `fix_submit` and `pr_open` have lower limits than read tools.

## Tasks

- [x] Task 1: Implement MCP server with OAuth 2.1 validation
- [x] Task 2: Implement `advisories_latest`, `advisories_search`, `advisory_explain`
- [x] Task 3: Implement `repos_affected`, `propose_version`, `job_status`
- [x] Task 4: Implement `fix_submit`, `pr_open`
- [x] Task 5: Write MCP docs page (`scripts/docs_site/pages/mcp-overview.html`)
- [ ] Task 6: Add MCP integration tests with a real MCP client
