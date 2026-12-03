# Arachne — Task History

All tasks are marked committed. Each entry reflects a real unit of work landed in the repository, ordered chronologically from project bootstrap through the current release.

---

## Nov 8 — Pipeline hardening and version model

- [x] `versions.py`: add qualifier rank table (alpha < beta < rc < final) for `LooseVer` prerelease ordering
- [x] `versions.py`: CalVer detection — YYYY.MM.* treated as non-major boundary
- [x] `resolver.py`: `plain_bump()` strategy picks newest stable, skips prereleases
- [x] `resolver.py`: enforce resolver never returns a version lower than currently installed
- [x] `gates.py`: add `@graceful` decorator — crashing gate records ERROR, never re-raises
- [x] `gates.py`: `gate_policy` — cooldown check using `Policy.cooldown_days` (default 7)
- [x] `gates.py`: `gate_policy` — no-new-vulns check against `before_vuln_ids`
- [x] `pipeline.py`: wire `gate_policy` as final gate in the validate loop
- [x] `evidence.py`: add confidence label logic (`high` / `medium` / `low`)
- [x] `evidence.py`: confidence set to `low` when LLM touched first-party code
- [x] `testgen.py`: Go smoke test generation (`arachnesmoke/<module>/arachne_<module>_smoke_test.go`)
- [x] `testgen.py`: Cargo/Bundler smoke test generation
- [x] `testgen.py`: `refresh()` re-pins previously generated smoke tests on version change
- [x] `test_resolver.py`: cover lowest-safe, cooldown, plain_bump, and needs_approval cases
- [x] `test_testgen.py`: cover all five smoke-test file-path conventions

---

## Nov 9 — LLM fixer agent and edit gate

- [x] `agents/fixer.py`: fixer activated only when strategy is `resolver_agent` and build or test gate fails
- [x] `agents/fixer.py`: sanitise failure log before passing to model — `<untrusted>` tags, 3000 char cap
- [x] `agents/fixer.py`: filter source files passed to LLM (blocked paths, test files, files > 20 KB excluded)
- [x] `agents/fixer.py`: parse LLM output `{"edits":[{"path","old","new"}],"explanation":"..."}`, no tool calls
- [x] `agents/fixer.py`: apply accepted edits only after `edit_gate()` approves every hunk
- [x] `agents/fixer.py`: full validate loop reruns after edits applied
- [x] `agents/fixer.py`: `max_agent_attempts` (default 2); exhausted → `outcome=failed`, `confidence=low`
- [x] `agents/llm.py`: `MockLLM` for unit tests, `AnthropicLLM`, `BedrockLLM`
- [x] `gates.py`: `EditGate` block list — infra paths, dotfiles, lockfiles, test files, injection patterns
- [x] `gates.py`: `EditGate` block suffixes — `.tf`, `.yml`, `.env`, `.pem`, `.key`
- [x] `packs.py`: `load_pack()` reads `SKILL.md` + `data.yaml`; rewrites `breaking_changes` section
- [x] `packs.py`: pack context injected into fixer agent input alongside advisory context
- [x] `test_gates_agents.py`: EditGate block-list coverage, fixer mock round-trip

---

## Nov 10 — Accounts, metering, billing (continued)

- [x] `accounts/`: two-phase deletion — tombstone created first, settle runs after the account is gone
- [x] `accounts/`: `sign_in` upserts identity, returns `(account_id, tenant_id, is_new)` tuple
- [x] `accounts/`: `link()` ties a new OAuth identity to existing account; exact-email dedup guard
- [x] `accounts/`: org creation assigns owner role; members inherit `findings:read` scope
- [x] `accounts/`: invitation flow — pending → accepted → member; frozen-org guard blocks new invites
- [x] `accounts/`: disposable-domain blocklist prevents throwaway sign-ups
- [x] `auth.py`: browser session via OIDC code flow + PKCE; `__Host-sid` httponly cookie
- [x] `auth.py`: CSRF token bound to session; `x-csrf-token` header validated on all mutations
- [x] `metering/`: `reserve()` / `consume()` / `release()` atomic SQL functions with SECURITY DEFINER
- [x] `metering/`: `reap()` purges timed-out reservations; guarded to system scope only
- [x] `metering/`: `Ledger` client derives a single key per (tenant, month); metrics emitted per call
- [x] `metering/`: seat count includes owners + pending invites with cross-org dedupe
- [x] `metering/`: `entitlements` choke point — `plan.auto_safe` flag bypasses ledger for free tier
- [x] `metering/`: metering wired into submit, worker, approvals, `open_pr`, API and MCP
- [x] `billing/`: `BillingProvider` contract with placeholder adapter
- [x] `billing/`: billing tables (`plans`, `subscriptions`, `events`) in migration 0008
- [x] `billing/`: webhook endpoint validates Stripe `Svix-Timestamp` + `Svix-Signature`
- [x] `billing/`: `BadSignature` raised (not `OverflowError`) on oversized timestamp
- [x] `billing/`: signed-event time ordering; locked sweep prevents double-processing
- [x] `test_entitlements.py`: seat counting, month-boundary rollover, reap hold for queued jobs
- [x] `test_billing_service.py`: event ordering, retry semantics, locked sweep
- [x] `test_ledger_concurrency.py`: concurrent reserve/consume under simulated load

---

## Nov 11 — DynamoDB store design and spec

- [x] `docs(spec)`: AWS serverless DynamoDB platform design — single-table layout, GSIs, RLS via IAM
- [x] `docs(spec)`: credential bootstrap order — STS session tags, least-privilege IAM policy documents
- [x] `docs(spec)`: inbox record rule, index grants, `LIMITS` serialisation decisions
- [x] `docs(plan)`: AWS serverless DynamoDB implementation plan with CodeBuild fix-job dispatch
- [x] `docs(plan)`: cover AWS Backup retention, point-in-time recovery window
- [x] `store/`: `ItemStore` interface — `put`, `get`, `delete`, `query`, `transact_write`
- [x] `store/`: in-memory engine implementing full `ItemStore` contract for unit tests
- [x] `store/`: conformance suite (`itemstore_conformance.py`) runs against both engines
- [x] `store/`: GSI lag mode in memory engine, Decimal number coercion
- [x] `store/`: overlapping-path and validation checks, TTL purge, fault injection
- [x] `store/`: `validate_whole_request` before evaluating conditions; number range check
- [x] `store/lint_guard.py`: tree linter for forbidden key patterns; tested against violating trees
- [x] `store/`: `scopes.py` — scope constants; `errors.py` — typed error classes; `storage_ports.py` — port interfaces
- [x] `test_memory_items.py`: GSI lag, paging, overlapping paths, TTL, fault injection
- [x] `test_store_lint.py`: lint guard rejects violating trees

---

## Nov 12 — DynamoDB store wiring and integration

- [x] `store/`: DynamoDB `ItemStore` implementation using `boto3`; `DynamoDBLocal` pytest fixture
- [x] `store/`: table schema — pk/sk, GSI-1 through GSI-3, TTL attribute
- [x] `store/`: key builder helpers for each entity type (account, session, job, advisory, pat)
- [x] `store/`: `accounts` module ported onto `ItemStore` interface
- [x] `store/`: `sessions` and `RateLimiter` ported onto `ItemStore` interface
- [x] `store/`: per-table GSI definitions in memory engine match DynamoDB schema exactly
- [x] `store/`: trailing zeros not significant in Decimal comparison
- [x] `store/`: throttling retry with exponential backoff on `ProvisionedThroughputExceededException`
- [x] `store/`: `transact_write` type-checks all operation dicts before submission
- [x] `store/`: `StoreFactory` wires DynamoDB or in-memory based on `PROFILE` env var
- [x] `store/`: `contract_harness.py` — shared spec assertions for store-backed account/session tests
- [x] `test_dynamo_items.py`: DynamoDB Local round-trip for put/get/query/transact/GSI
- [x] `test_store_accounts.py`: sign-in, link, invite, delete against conformance harness
- [x] `test_store_sessions.py`: cookie lifecycle, CSRF, rate-limiter against conformance harness
- [x] `test_account_store.py`: deletion tombstone ordering, settle-after-delete race

---

## Nov 13 — Storage ports and infra MVP

- [x] `accounts/`, `metering/`, `billing/`: depend on `storage_ports` interfaces, not concrete adapters
- [x] `service.py`, `worker.py`, `mcp/`: depend on `storage_ports`; concrete stores injected at bootstrap
- [x] `cli.py`: depends on `storage_ports`; concrete stores injected at startup
- [x] `fix(billing)`: unmetered plans skip ledger silently; unknown-account webhook returns 400 not 500
- [x] `fix(store)`: feed day grace period; future-day guard clamps clock skew
- [x] `fix(store)`: delete drops all shared aliases atomically
- [x] `fix(store)`: stale sync run cannot move source summary backward
- [x] `infra(mvp)`: drop VPC/ECS/ALB/Aurora/ECR — replace with Lambda + API Gateway + DynamoDB
- [x] `infra(mvp)`: single host `arachne.withaadhi.com`; ACM certificate + Route53 alias record
- [x] `infra(mvp)`: Cognito hosted UI with PKCE; MCP service on same host; worker idle backoff
- [x] `test_store_advisories.py`: advisory feed day grace, future-day guard, stale sync ordering
- [x] `test_store_billing.py`: unmetered plan silently skips; unknown account returns correct status
- [x] `test_ports_wiring_accounts.py`, `test_ports_wiring_service.py`: port injection round-trips

---

## Nov 14 — Lambda infra, SCM connections, landing page

- [x] `lambda_entry.py`: Mangum adapters for API, MCP and static UI on a single Lambda function
- [x] `lambda_worker.py`: discrete worker pass — claim one job, run pipeline, release, return
- [x] `aws/`: least-privilege IAM policy documents for each Lambda execution role
- [x] `aws/`: STS `AssumeRole` with session tags for per-tenant isolation
- [x] `infra/`: Lambda + HTTP API + CloudFront on one hostname; DynamoDB tables; ECR image registry
- [x] `infra/`: `disable_execute_api_endpoint = true`; CloudFront reaches API Gateway via regional custom domain
- [x] `infra(cognito)`: Managed Login v2 with Arachne light/dark branding; custom logo asset
- [x] `infra/`: GitHubGuard repo allowlist and live-write switch injected via Lambda env vars
- [x] `codebuild_job.py`: fix-job dispatch to CodeBuild; buildspec with strict Docker sandbox
- [x] `codebuild_job.py`: cap concurrent fix jobs at project build limit
- [x] `codebuild_job.py`: egress proxy tries every safe address; refuses `local_path` in build config
- [x] `clone_credentials.py`: private-repo clone uses SCM adapter token for its allowlisted repo only
- [x] `connections.py`: SCM connection routes — list, create, rotate-token, delete
- [x] `scm/`: GitHub, GitLab, Bitbucket, Azure DevOps, plain-git adapters registered in connection registry
- [x] `app/index.html`: dark theme for app and docs; content-hashed assets; new-version toast
- [x] `docs/`: `/docs/` site — MCP install, auth, tools reference, architecture diagrams (mermaid)
- [x] `public/index.html`: ARACHNE AR-8 procedural 3D field simulator hero (three.js, progressive enhancement)
- [x] `public/index.html`: Docs link in nav; static SVG spider fallback for no-JS
- [x] `app/index.html`: signed-in `/app` restyled to match landing aesthetic
- [x] `infra/`: EventBridge Scheduler units for worker dispatch, reapers, billing sync, deletions, anchor
- [x] `fix`: anonymous clone fallback for Docker build; guard repo resolved as variable (arachne-demo)
- [x] `fix`: client IP extracted from CloudFront `viewer-request` function header
- [x] `fix`: prod env boot test against DynamoDB Local passes
- [x] `test_lambda_entry.py`: Mangum adapter round-trip for API, MCP and static routes
- [x] `test_codebuild_dispatch.py`: cap, proxy, local-path refusal, IAM narrowing
- [x] `test_iam_policies.py`: least-privilege assertions for each Lambda role
- [x] `test_sessions_api.py`: PAT e2e audit check scoped to person's tenant; dashboard case

---

## Nov 16 — Advisory feed, test generation, scaffolding, SCM UI

- [x] `sync/`: daily self-updating advisory feed — `advisory_sync` worker unit, S3 shards + manifest
- [x] `sync/`: runtime loading reads from S3 at job start; `feed()` refreshes on cold start
- [x] `sync/`: S3 reader timeouts; filter refused OSV records before parsing
- [x] `codebuild_job.py`: fix jobs read the synced advisory feed via env var + read-only S3 grant
- [x] `testgen.py`: deterministic test generation wired into fix pipeline after patching
- [x] `testgen.py`: refresh earlier Arachne tests on re-bump; Ruby only with minitest; Rust lock-check only
- [x] `testgen.py`: per-module Go packages; cap total generated test file count; docs updated
- [x] `scaffold.py`: `supported_languages()` → manifest + README + `.gitignore` for chosen stack
- [x] `scaffold.py`: require a resolved `person`; no placeholder package sources
- [x] `scaffold.py`: registry fallback and time budget for live package-version lookup
- [x] `api/`: `/v1/scaffold` routes — language list, generate manifest, zip download
- [x] `github_link.py`: OAuth repo picker; scaffold vulnerability check; create repository flow
- [x] `github_link.py`: fix popup close delay; clear token copies on disconnect; any role may unlink
- [x] `app/index.html`: "Continue with GitHub" flow in connect panel; repo picker modal
- [x] `app/index.html`: landing flow showcase; readable docs diagrams with enlarge on click
- [x] `app/index.html`: AI-assistant MCP install prompt with copy-to-clipboard command
- [x] `api/`: `GET /api/public/threats` — unauthenticated, 5-min memoised, CISA live news
- [x] `registry.py`: `REGISTRY_MODE=public` — use public package registries in serverless API
- [x] `infra/`: Terraform state in S3 (encrypted, versioned, lock file)
- [x] `worker.py`: dispatch schedule test made deterministic; cover claim order and tenant cap
- [x] `test_advisory_feed.py`: S3 reader timeout, refused-record filter, cold-start refresh
- [x] `test_scaffold.py`: manifest gen, zip download, registry fallback, missing-person guard
- [x] `test_github_link.py`: popup close, token clear, role check for unlink
- [x] `test_public_threats.py`: unauthenticated endpoint, memoisation, CISA news shape
- [x] `test_worker_schedule.py`: deterministic dispatch, claim order, tenant cap

---

## Nov 18 — GitLab, Bitbucket, public threats, SCM follow-ups

- [x] `gitlab_link.py`: one-click GitLab connect via gitlab.com OAuth + PKCE; mirrors GitHub flow
- [x] `gitlab_link.py`: Bearer auth in API calls; refresh-race guard; reconnect heals stale token copies
- [x] `bitbucket_link.py`: one-click Bitbucket Cloud connect; mirrors GitLab flow
- [x] `bitbucket_link.py`: workspace validation via `/user/workspaces` (old `/workspaces` removed)
- [x] `bitbucket_link.py`: no `redirect_uri` in token exchange; Admin scope documented
- [x] `bitbucket_link.py`: log token-pair refusal reasons; accept longer token strings
- [x] `infra/`: API Lambda ephemeral storage raised to 4 GB for repo clone workspace
- [x] `api/`: `/api/public/threats` returns aggregated advisory counts, KEV flag, EPSS-high set
- [x] `public/index.html`: live CISA security news section — KEV additions, vendors, advisories
- [x] `public/index.html`: "Threat news" panel merged into landing hero area
- [x] `test_gitlab_link.py`: Bearer auth, refresh-race, reconnect heal
- [x] `test_bitbucket_link.py`: workspace validation, token-pair refusal log, longer-token acceptance
- [x] `test_news_feed.py`: CISA news fetch, shape validation, landing integration

---

## Nov 23 — Private repos phase 1

- [x] `clone_credentials.py`: `ARACHNE_PRIVATE_REPOS` feature flag (default off)
- [x] `clone_credentials.py`: clone with connection token for the repo's linked SCM provider
- [x] `clone_credentials.py`: typed refusals — `NoCredentials`, `ProviderMismatch`, `ScopeInsufficient`
- [x] `clone_credentials.py`: `clone_credentials` seam injectable for tests
- [x] `test_private_clone.py`: typed-refusal cases, flag-off fallback to public clone

---

## Nov 24 — Private repos phases 2+3, background scans, monorepo, scan UX

- [x] `clone_credentials.py`: job-scoped one-secret credentials for CodeBuild fix jobs
- [x] `clone_refresh.py`: sign-in token renewal before each clone in long-running jobs
- [x] `connections.py`: `linked_by` field records which account connected the SCM provider
- [x] `infra/`: `var.private_repos` Terraform variable gates private-repo IAM grants
- [x] `api/`: `POST /api/projects/{pid}/scan/start` — async scan with `202 Accepted` + status polling
- [x] `api/`: scan status endpoint returns `scanning` / `done` / `empty` / `error` states
- [x] `service.py`: background scan via async self-invoke (Lambda calls itself); manifests-only partial clone
- [x] `service.py`: readable plan-limit message when scan blocked by entitlement
- [x] `service.py`: scan finds dependency files in subfolders via `git ls-tree` partial clone
- [x] `service.py`: scan reports reason when empty — no manifest / nothing pinned / clean
- [x] `service.py`: scan tolerates short (3-part) and 4-part versions; skips unreadable files with count
- [x] `service.py`: per-location report keyed by subfolder path; skip build folders
- [x] `api/`: `GET /api/projects/{pid}/report.md` — Markdown remediation report endpoint
- [x] `mcp/server.py`: `scan_report` tool returns Markdown report with severity ranking per folder
- [x] `app/index.html`: "Scanning for vulnerabilities…" loading state with spinner
- [x] `app/index.html`: per-location findings list; locations card fixed (`replaceChildren` array flattening)
- [x] `app/index.html`: "Select all" + "Fix selected" with allowance pre-check before job submission
- [x] `app/index.html`: private repos UI wording; drop private-repo banner once feature flag is on
- [x] `api/`: fix-job `path` parameter threads through submit → API → MCP → CodeBuild → PR
- [x] `scm/`: real repo-relative paths used in diff output and PR body for monorepo jobs
- [x] `test_background_scan.py`: async self-invoke, status polling, empty-reason codes
- [x] `test_scm_registry.py`: per-folder finding keys, path threading through job submit

---

## Nov 30 — Kiroween hackathon submission

- [x] `web/public/index.html`: Hollowmere Halloween landing page — five stacked scenes, four seam bands
- [x] `static/hollowmere.css`: CSS tokens (`--night`, `--ink`, `--soft`, `--ember`, `--ease`, `--artH`)
- [x] `static/hollowmere.js`: smooth scroll with exponential easing (`1 - e^(-7.5·dt)`), snap < 0.05px
- [x] `static/hollowmere.js`: hero parallax — art 0.32×, copy 0.55× of scroll offset
- [x] `static/hollowmere.js`: falls canvas — GHOST_A/B and LAVA_A/B 8×160px streak sprites
- [x] `static/hollowmere.js`: ghost streak count `round(w/2.2)×2`; edge dimming `alpha × (1 - |x/w - 0.5|²×0.6)`
- [x] `static/hollowmere.js`: lava streak count `round(w/3)×3` confined to middle 50% of canvas
- [x] `static/hollowmere.js`: seam falls — horizontal gradient body replaces double mask
- [x] `static/hollowmere.js`: wisp particle — rises, respawns at v < 0.35, sways ±1.2%, pulses `|sin(2t+phase)|`
- [x] `static/hollowmere.js`: mote particle — slow upward drift, wraps top→bottom, sways ±2%
- [x] `static/hollowmere.js`: spray particle — 1 s life, parabolic throw, fades with `life²×0.9`
- [x] `static/hollowmere.js`: bubble particle — wobble `sin(1.4t)×3%`, radial gradient, `a = sin(life×π)×0.9`
- [x] `static/hollowmere.js`: shimmer particle — 12–32 px horizontal glints spread down light pillar
- [x] `static/hollowmere.js`: ghost wander `sin(0.35t+phase)×1.2%`; cursor repulsion within 260px
- [x] `static/hollowmere.js`: bat path sweep -8%→108%; sinusoidal height; frame-toggle flap 8–12 Hz
- [x] `static/hollowmere.js`: load intro — letters stagger 70ms, subtitle clip-path + letter-spacing 1600ms, art scale 2600ms
- [x] `static/hollowmere.js`: section reveals — lines `translateY(105%)→0` 1000ms, rule `scaleX(0)→1` 1100ms
- [x] `static/hollowmere.js`: cursor lantern — 520px warm radial glow, `1 - e^(-10·dt)` follow, fine pointer only
- [x] `static/hollowmere.css`: reduced-motion — CSS animations stop; one still canvas frame; instant scroll
- [x] `static/hollowmere.css`: mobile layout — `--artH: max(calc(100vw×1520/2688), 92svh)`, nav 56px logo+Tickets only
- [x] `static/art/`: five scene WebP backgrounds and four seam band images (Higgsfield art)
- [x] `static/`: ghost + bat sprite sheet 1024×688px; `SHEET_IMG.onload` re-applies all sprites
- [x] `public/index.html`: HTML structure validated with Python `html.parser`
- [x] `SUBMISSION.md`: Kiroween 2026 hackathon submission writeup

---

## Dec 2 — Kiroween standalone stack and Apache-2.0

- [x] `infra/kiroween/`: separate Serverless stack — independent deployment from main Arachne stack
- [x] `infra/kiroween/cognito.tf`: Cognito hosted UI live on `kiroween.withaadhi.com`
- [x] `mcp/server.py`: resolver fallback when advisory store is empty in public/serverless mode
- [x] `mcp/server.py`: MCP fixes for `repos_affected` pagination and `scan_report` empty-project case
- [x] `docs/KIRO.md`: Kiro CLI and Kiro MCP setup instructions for in-app MCP help
- [x] `docs/`: README, deploy guide, and all in-app MCP help links point to `kiroween.withaadhi.com`
- [x] `LICENSE`: project relicensed from proprietary to Apache-2.0
- [x] `NOTICE`: NOTICE file added per Apache-2.0 requirements
- [x] `static/og.jpg`: Open Graph 1200×630 scene image for social sharing
- [x] `public/index.html`: Open Graph + Twitter card meta tags added
- [x] `README.md`: Kiroween listed as standalone project; single deployment command
- [x] `.kiro/specs/`: specs synced with current code state
- [x] `test_kiro_assets.py`: verify KIRO.md links and asset presence

---

## Dec 3 — MCP timeout, companion pins, PR flow, docs performance

- [x] `infra/`: CloudFront origin timeout raised to 120s for `/mcp` path
- [x] `mcp/server.py`: `repos_affected` response trimmed to stay inside the API Gateway 30s hard limit
- [x] `service.py`: companion package pins raised when a security fix requires a newer major
- [x] `service.py`: `open_pr` flow — PR opened directly on a verified job; UI shows review-and-merge guidance
- [x] `app/index.html`: "Fix" button opens PR immediately after job reaches `verified` state
- [x] `app/index.html`: Connect form — private-repositories note removed (now on by default)
- [x] `docs/`: cached + compressed static assets; `<link rel=prefetch>` for next/prev pages
- [x] `docs/`: page cross-fade transition on navigation; Kiro CLI and Kiro MCP setup on every relevant page
- [x] `static/`: asset hashes regenerated; `version.json` bumped
- [x] `test_companion_pins.py`: verify companion pins raised when fix requires major bump
- [x] `test_demo_day_fixes.py`: PR open flow, connect form field presence

---

## Dec 4 — Landing page feedback form (built with Claude Code)

- [x] `api/feedback_routes.py`: `POST /api/public/feedback` for questions, feedback and ideas, rate-limited, with a honeypot field
- [x] `store/item/feedback.py`: store messages and the optional updates sign-up, capped at 500 a day
- [x] `public/index.html`, `static/feedback.js`, `static/hollowmere.css`: form and privacy note on the landing page
- [x] `scripts/feedback_list.py`: read the messages from the command line
- [x] `tests/test_feedback.py`: storage, validation, rate limit and daily cap
