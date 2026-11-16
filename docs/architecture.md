# Architecture

## Overview

```mermaid
flowchart LR
  subgraph Clients
    FDE[FDE Workbench UI] -->|OAuth bearer| API
    AGENT[MCP client] -->|OAuth bearer, aud=MCP| MCP
    GH[GitHub webhooks] -->|HMAC-signed| API
  end
  API[API / Workbench] --> PG[(Postgres: RLS per tenant, queue, approvals, hash-chained audit)]
  MCP[MCP server, account-authenticated: advisories_latest, advisories_search, advisory_explain, repos_affected, propose_version, job_status, fix_submit, pr_open] --> PG
  PG --> W[Worker: claim w/ per-tenant cap, lease, retries]
  W --> PIPE
  subgraph PIPE[Orchestrated pipeline - orchestrator holds all credentials]
    P[planner] --> R[resolver: lowest safe version + cooldown/provenance] --> PA[patcher: manifest + lockfile]
    PA --> V{validator gates}
    V -- residual breakage --> F[fixer agent: LLM, NO tools] --> EG[EditGate: deterministic] --> V
    V --> PW[PR-writer: evidence bundle]
  end
  PIPE -. runs repo code only in .-> SB[[Sandbox: no cloud/git creds, egress = registry mirror]]
  KB[(enterprise-security-kb: vuln DB, packs, policy)] --> PIPE
  PW --> APPROVE{{human approval}} --> SCM[SCM adapter: GitHub / local] 
```

Gates (each labelled `pass | fail | unverifiable | needs_approval | error | skipped`; a crashing gate becomes `error`, never an exception):
1. **clean_room_reinstall** - delete venv/node_modules, reinstall from the lockfile via the mirror.
2. **independent_rescan** - the fix is driven by manifest/lock declarations; the rescan matches the *installed inventory* (`pip list` / `npm ls`) instead.
3. **build**.
4. **test_delta** - baseline vs after, by test name: fails on lost/deleted tests, newly skipped, count drop, or modified test files. Red/absent baseline = `unverifiable`
   (but tests that break despite a red baseline still `fail`).
   Generated smoke tests (`testgen.py`, deterministic, no LLM; `ARACHNE_GENERATE_TESTS`, default on) are written after the fix and before this gate: installed version == planned version,
   importable, and (Python/JS) the names the project imports still exist. A failing one fails the gate naming its file; skipped ones prove nothing; no runner = `tests not generated: <reason>`.
   They are smoke tests, not behavioural coverage, and do not turn an absent baseline into `verified`. They ship in `result.generated_tests`, the diff/patch, the PR and the UI. No generator for maven/composer/nuget.
5. **policy** - no new vulnerable version anywhere in the installed tree; package-age cooldown; optional provenance requirement.
Plus: major-version bumps stop at `needs_approval` before anything is patched.

Outcomes: `verified`, `failed`, `unverifiable`, `needs_approval`, `no_fix_available` (explicit "no fix known", never null), `nothing_to_fix`.
Confidence label: high (dependency-only), medium (approved major), **low** (LLM touched first-party code), low (unverifiable).

## Repository layout

| Path | Contents |
|---|---|
| `enterprise-security-kb/languages/<lang>/` | per language: `packs/` (SKILL.md + data.yaml), `golden/` (OSV advisories), `fixtures/` (seeded repos + fictional advisories), `STATUS.md` (tier) |
| `enterprise-security-kb/vulndb/` | shared feeds: KEV/EPSS joins, sync state, licence notes (SOURCES.md) |
| `enterprise-security-kb/policy/`, `lessons-learned.md` | approved versions, lessons |
| `remediation-framework/src/remediation/` | pipeline, gates, resolver, ecosystems, agents, sandbox, SCM, sync, DB/queue, auth, API+UI, MCP, eval harness |
| `remediation-framework/fixtures/packages/` | fictional packages served by the hermetic mirror |
| `remediation-framework/migrations/`, `tests/`, `evals/` | Alembic migrations, tests, generated eval report |
| `infra/terraform/`, `docker/`, `.github/workflows/`, `scripts/` | AWS IaC (validated only), images, CI, helper scripts |
| `docs/` | this documentation |
