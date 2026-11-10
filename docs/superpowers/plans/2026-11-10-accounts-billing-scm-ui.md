# Accounts, Metering, Billing Seam, Multi-SCM and Spider UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add login, per-person monthly usage limits, a provider-neutral billing seam with a placeholder provider, multi-SCM connect, code-creation modes, and the spider UI to the existing remediation engine, to production standard.

**Architecture:** New packages `accounts/`, `metering/`, `billing/` beside the existing engine; Postgres stays the single source of truth (RLS per tenant, plus a new per-account RLS scope for person-level data). Usage is an append-only ledger written only through SECURITY DEFINER SQL functions that take a per-person advisory lock. SCM providers implement the existing `SCMAdapter` Protocol and are chosen by a registry from a project's connection record. The UI is plain HTML/CSS/JS served by the existing FastAPI app.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy 2 (`text()` SQL, as `db.py` does), Alembic, PyJWT, pytest against real Postgres (existing `db` fixture), Playwright for e2e, Terraform (validate/plan only).

**Spec:** `docs/superpowers/specs/2026-11-10-accounts-billing-scm-ui-design.md` (approved 2026-11-10). Read it first; section numbers below refer to it.

## Global Constraints

- One use = one PR created; scans, suggestions and PR-less outcomes never consume (spec 5.2).
- Free allowance: **3 per person per calendar month, UTC**; no stored counter, period derived from `usage_events` (spec 5.2).
- Allowance and plan belong to the **person**, never the org (spec 5.1, owner answer 2).
- At the limit the only ways forward are: pay, "Request more uses" (admin grant, audited), or wait for the 1st (owner answer 3).
- Hatchling is blocked at the limit; paid plans default to metered overage (spec 5.3).
- Only the payment-provider adapter is a placeholder; no schema or quota code may name a processor (spec 4).
- Plan prices are `NULL`/"TBD"; plan limits for Weaver/Warden/King are seeded placeholders (spec 5.3, 7).
- `auto_safe` opens PRs only, never merges; patch/minor bumps with all five gates passing; majors become `needs_approval` (spec 5.6, 7a).
- Generated tests: separate labelled folder, new files only, excluded from the test-delta baseline (spec 5.6).
- Max job wall-clock 30 min; reaper releases reservations older than 40 min unless the lease is live (spec 7a).
- GitHub PAT path allowed only under the dev/testbed profile; production profile refuses it (spec 7a).
- Secrets only via `secrets.py` file-mounted store; never in repo, logs, prompts or audit detail.
- Terraform is `validate`/`plan` only; no AWS apply without the owner's explicit go-ahead (spec 3).
- UI: no third-party trackers or runtime CDNs; reduced-motion respected; the approved v1 mockup is the baseline unchanged.
- Existing 212 tests, ruff, bandit and pip-audit must stay green after every task.

## Review Focus

1. **Race on the last free use:** 50 parallel `reserve` calls at allowance 3 produce exactly 3 reservations (Task 6).
2. **Month boundary:** a reservation made 23:59:59 UTC on the 31st and consumed after midnight counts in the month it was reserved (Task 6).
3. **Replayed or reordered billing webhook:** duplicate, out-of-order and unsigned events leave subscription state unchanged or correct (Task 10).
4. **Identity collisions:** same verified email via GitHub and Google links to one account; plus-tag/Gmail-dot variants and delete-then-resign-up do not reset the month (Tasks 2, 3).
5. **Cross-person data leak:** person A cannot read person B's usage, requests or connections through any endpoint (Tasks 1, 8, 11).

---

## Part A: Accounts

### Task 1: Account schema and per-person RLS

**Files:**
- Create: `remediation-framework/migrations/versions/0003_accounts.py`
- Modify: `remediation-framework/src/remediation/db.py` (add `Database.account`)
- Test: `remediation-framework/tests/test_accounts_schema.py`

**Interfaces:**
- Produces: tables `accounts(id uuid, email text, email_norm text unique, display_name, created_at, deleted_at)`, `identities(provider text, subject text, account_id, PK(provider,subject))`, `memberships(tenant_id, account_id, role CHECK in owner/admin/member/viewer, PK(tenant_id,account_id))`, `identity_tombstones(key_hash text PK, period date, created_at)`, `invitations(id, tenant_id, email_norm, role, token_hash, expires_at, accepted_at)`. `Database.account(account_id: str|UUID) -> ContextManager[Connection]` sets `app.account_id` (transaction-local) the way `tenant()` sets `app.tenant_id`. RLS: account-scoped tables visible only when `app.account_id` matches; `memberships` also readable under the tenant scope for that tenant.

- [ ] **Step 1: Write failing tests** `test_account_rls_isolates_people` (A's `Database.account(A)` cannot SELECT B's `accounts`/`identities` row; returns 0 rows), `test_membership_role_check` (role `root` rejected), `test_migration_down_up` (downgrade to 0002 then upgrade to head succeeds).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_accounts_schema.py -q` → FAIL (no tables).
- [ ] **Step 3: Implement** migration in the style of `0001_initial.py` (raw SQL string, `FORCE ROW LEVEL SECURITY`, grants to `rem_app`) and `Database.account`.
- [ ] **Step 4: Run** the test file → PASS; run full suite → still green.
- [ ] **Step 5: Commit** `feat(accounts): schema, per-person RLS`.

### Task 2: Identity normalisation and abuse blocklist

**Files:**
- Create: `remediation-framework/src/remediation/accounts/__init__.py`, `accounts/identity.py`, `accounts/disposable_domains.txt`
- Test: `remediation-framework/tests/test_identity.py`

**Interfaces:**
- Produces: `normalise_email(email: str) -> str` (lower-case; strip `+tag`; strip dots for `gmail.com`/`googlemail.com` and map the latter to `gmail.com`); `is_disposable(email: str) -> bool`; `identity_key_hash(provider: str, subject: str, email_norm: str, salt: bytes) -> str` (hex HMAC-SHA256).

- [ ] **Step 1: Failing tests:** `Jo.Hn+x@Gmail.com` → `john@gmail.com`; `a@googlemail.com` → `a@gmail.com`; non-Gmail dots preserved; `x@mailinator.com` disposable; hash is stable for equal input and differs per salt.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** as above (blocklist file loaded once). **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 3: AccountStore (sign-in, linking, orgs, deletion)

**Files:**
- Create: `remediation-framework/src/remediation/accounts/store.py`
- Test: `remediation-framework/tests/test_account_store.py`

**Interfaces:**
- Consumes: Task 1 tables, Task 2 functions, `Database`.
- Produces: `class AccountStore(db, salt: bytes)` with `sign_in(provider, subject, email, email_verified: bool, name) -> Account` (refuses `email_verified=False` and disposable email with `SignInRefused`; links an identity to an existing account with the same `email_norm`; creates a personal tenant + owner membership on first login), `create_org(account_id, name) -> str`, `invite(tenant_id, inviter_id, email, role) -> str` (returns single-use token; stores hash only), `accept_invite(account_id, token)`, `set_role(tenant_id, actor_id, target_id, role)` (admin+ only, last owner cannot be demoted), `delete_account(account_id)` (writes tombstone `identity_key_hash` for the current month, soft-deletes, removes memberships; sole-owner orgs frozen read-only).

- [ ] **Step 1: Failing tests:** `test_same_email_two_providers_one_account`; `test_unverified_email_refused`; `test_first_login_creates_personal_org`; `test_last_owner_cannot_be_demoted`; `test_delete_then_resignup_keeps_tombstone` (tombstone row exists and `sign_in` for the same identity returns an account flagged `reset_blocked_until` = first of next month); `test_invite_token_single_use_and_expires`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** with `text()` SQL; every mutation calls `db.audit(...)`. **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 4: Browser sessions (OIDC code flow, cookie, CSRF)

**Files:**
- Create: `remediation-framework/src/remediation/accounts/sessions.py`, `api/auth_routes.py`
- Modify: `api/app.py` (include router; `need()` accepts a valid session cookie or a bearer token, produces the same `Principal` plus `account_id`), `devidp.py` (support code flow for dev), `auth.py` (`Principal.account_id: str|None = None`)
- Test: `remediation-framework/tests/test_sessions_api.py`

**Interfaces:**
- Produces: routes `GET /auth/login` (PKCE, state, nonce, sets short-lived cookie), `GET /auth/callback`, `POST /auth/logout`, `GET /auth/me -> {account, memberships, usage}`; session cookie `__Host-sid` (HttpOnly, Secure, SameSite=Lax, server-side session id stored hashed in table `sessions`); CSRF: mutating requests with cookie auth require header `x-csrf-token` equal to the session's token. `sessions` table added to migration `0003`.
- Rate limit: `/auth/*` 20 requests/min/IP in-process token bucket plus Postgres-backed failure counter for repeated callback failures.

- [ ] **Step 1: Failing tests (dev IdP):** full login yields cookie and `/auth/me` 200; tampered `state` → 400; replayed code → 400; POST without CSRF header → 403; logout invalidates session server-side (old cookie → 401); bearer auth still works unchanged for existing tests.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** new tests plus `tests/test_api_mcp_e2e.py` → PASS. **Step 5: Commit.**

---

## Part B: Metering

### Task 5: Usage ledger schema and SQL functions

**Files:**
- Create: `remediation-framework/migrations/versions/0004_metering.py`
- Test: `remediation-framework/tests/test_usage_sql.py`

**Interfaces:**
- Produces tables: `plans(code text PK, name, included_uses int, repo_limit int, seat_limit int, overage_mode text CHECK in ('blocked','metered','prepaid'), price_note text, features jsonb)`; `account_plans(account_id PK, plan_code, since)`; `usage_events(id bigserial, account_id, job_id uuid, kind text CHECK in ('reserve','consume','release','grant'), period date, qty int default 1, reason text, created_at)` with **unique partial index** so a job has at most one terminal (`consume`|`release`) row; `usage_requests(id, account_id, message, status CHECK pending/granted/declined, decided_by, granted_qty, created_at)`.
- Functions (SECURITY DEFINER, `search_path=public`): `usage_reserve(p_account uuid, p_job uuid, p_now timestamptz) -> text` returns `'ok'` or `'quota_exhausted'`; `usage_consume(p_account, p_job, p_now) -> void` (idempotent); `usage_release(p_account, p_job, p_reason text) -> void` (idempotent; no-op if consumed); `usage_reap(p_now, p_max_age interval, p_keep uuid[]) -> int`; `usage_status(p_account, p_now) -> (allowance, consumed, reserved, remaining, resets_at)`. Period = `date_trunc('month', p_now AT TIME ZONE 'UTC')`; the reserve row's `period` is fixed at reserve time and consume/release reuse it. Each function takes `pg_advisory_xact_lock(hashtext(p_account::text))`.
- Seeds: `hatchling(3, repo 3, seat 1, blocked)`, `weaver`, `warden`, `king` with placeholder limits and `price_note='TBD'`, overage `metered`.

- [ ] **Step 1: Failing tests:** reserve×3 ok then 4th `quota_exhausted`; release frees a slot; consume twice is idempotent; consume after release is a no-op; grant of 2 raises allowance to 5 this period only; reap releases reservations older than 40 min except `p_keep`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** migration. **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 6: Ledger client and concurrency/month-boundary tests

**Files:**
- Create: `remediation-framework/src/remediation/metering/__init__.py`, `metering/ledger.py`
- Test: `remediation-framework/tests/test_ledger_concurrency.py`

**Interfaces:**
- Produces: `class Ledger(db)` with `reserve(account_id, job_id, now=None) -> None` (raises `QuotaExhausted(resets_at: datetime)`), `consume(account_id, job_id, now=None)`, `release(account_id, job_id, reason, now=None)`, `status(account_id, now=None) -> UsageStatus(allowance, consumed, reserved, remaining, resets_at, plan)`, `reap(now=None, keep=()) -> int`. `now` is injectable for tests.

- [ ] **Step 1: Failing tests:** `test_fifty_parallel_reserves_exactly_three_win` (threads, allowance 3); `test_month_boundary_counts_in_reserve_month` (reserve at `2026-12-31T23:59:59Z`, consume at `2027-01-01T00:00:05Z` → December consumed=1, January consumed=0, January remaining 3); `test_retry_same_job_does_not_double_reserve`; `test_release_after_pr_failure_restores_slot`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** thin wrapper over the SQL functions; translate `'quota_exhausted'` to the exception. **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 7: Entitlements

**Files:**
- Create: `remediation-framework/src/remediation/metering/entitlements.py`
- Test: `remediation-framework/tests/test_entitlements.py`

**Interfaces:**
- Consumes: `Ledger.status`, `account_plans`, `plans`.
- Produces: `can(account_id: str, action: str, *, tenant_id: str|None = None) -> Decision(allowed: bool, code: str, detail: dict)` for actions `connect_repo`, `submit_job`, `open_pr`, `set_mode_auto`, `invite_member`; codes `ok|quota_exhausted|repo_limit|seat_limit|payments_not_enabled|feature_locked`. Single choke point used by API, MCP and worker.

- [ ] **Step 1: Failing tests:** Hatchling at 3/3 → `submit_job` denied `quota_exhausted` with `resets_at`; repo_limit enforced at 3 connected repos; paid plan with `overage_mode='metered'` allowed past allowance; `set_mode_auto` denied on Hatchling with `feature_locked`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 8: Wire metering into the engine, API, reaper and request-more-uses

**Files:**
- Modify: `service.py` (`submit`, `execute_job`, `open_pr`), `worker.py`, `queue.py`/migration `0004` (`jobs.account_id uuid NOT NULL` via new column, backfill dev rows with a system account), `api/app.py`, `mcp/` tool handlers, `cli.py` (`remediation reap-usage`)
- Create: `api/usage_routes.py`
- Test: `remediation-framework/tests/test_metering_flow.py`

**Interfaces:**
- Consumes: `can(...)`, `Ledger`.
- Produces: `Service.submit(tenant, project_id, actor, idempotency_key, ..., account_id: str)` calls `Ledger.reserve` and enqueues in one logical step (reserve first; on enqueue failure release). `execute_job` releases when outcome is anything other than `verified`/`needs_approval`. A `verified` job keeps its reservation while awaiting `open_pr` approval (**plan's call: held up to 7 days, then released by `usage_reap` with `p_max_age` 7d for that state; flagged for owner review**); `decide(... reject)` releases; `open_pr` calls `Ledger.consume` after the PR exists. HTTP 402 body `{"error":"quota_exhausted","resets_at":...,"options":["upgrade","request_more","wait"]}`. Routes: `GET /v1/usage`, `POST /v1/usage/requests {message}`, `GET /v1/admin/usage/requests` (scope `usage:admin`), `POST /v1/admin/usage/requests/{id}/decide {granted_qty}` which writes a `grant` event and an audit entry. CLI `reap-usage` calls `usage_reap` (scheduled in Task 24).

- [ ] **Step 1: Failing tests:** submit at 3/3 → 402 with the three options; failed job releases; verified+approved+opened PR consumes exactly 1; double `open_pr` call consumes once; person A's `GET /v1/usage` never shows person B; admin grant of 2 lets a blocked person submit; request-more is rate limited to 1 pending per person.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** new tests plus full suite → PASS. **Step 5: Commit.**

---

## Part C: Billing seam

### Task 9: BillingProvider contract, placeholder provider, tables

**Files:**
- Create: `migrations/versions/0005_billing.py`, `src/remediation/billing/__init__.py`, `billing/provider.py`, `billing/placeholder.py`
- Test: `tests/billing_contract.py` (importable suite), `tests/test_billing_placeholder.py`

**Interfaces:**
- Produces tables: `billing_customers(account_id PK, provider, provider_customer_id)`, `subscriptions(id, account_id, plan_code, status CHECK trialing/active/past_due/canceled, current_period_end, provider_subscription_id)`, `invoices(id, account_id, provider_invoice_id, amount_minor, currency, status, url)` (mirror only), `billing_events(provider, event_id, received_at, payload jsonb, processed_at, PRIMARY KEY(provider,event_id))`.
- `class BillingProvider(Protocol)`: `name: str`; `create_customer(account_id, email) -> str`; `start_checkout(account_id, plan_code, success_url, cancel_url) -> CheckoutSession(url, id)`; `portal_url(account_id, return_url) -> str`; `parse_webhook(headers: Mapping, body: bytes) -> BillingEvent` (raises `BadSignature`); `report_usage(account_id, qty, idempotency_key) -> None`; `cancel(account_id) -> None`. `BillingEvent(id, type, account_id, plan_code|None, status|None, period_end|None)`.
- `PlaceholderProvider(secret: bytes)` signs/verifies its own webhooks with HMAC and can simulate `checkout.completed`, `payment.failed`, `subscription.canceled`. `NullProvider` raises `PaymentsNotEnabled` from every money method.
- `billing_contract.py` exposes `run_contract(provider_factory)` asserting: bad signature rejected, same event id parsed twice yields equal events, checkout URL is https, `report_usage` is idempotent by key.

- [ ] **Step 1: Failing tests:** contract suite passes for `PlaceholderProvider`; `NullProvider` raises `PaymentsNotEnabled`; no module under `billing/` other than `placeholder.py` imports a processor name (grep test for `stripe`, `razorpay`).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 10: Billing service and webhook endpoint

**Files:**
- Create: `src/remediation/billing/service.py`, `api/billing_routes.py`
- Modify: `app.py`, `metering/entitlements.py` (`payments_not_enabled`)
- Test: `tests/test_billing_service.py`

**Interfaces:**
- Produces: `BillingService(db, provider, ledger)` with `checkout(account_id, plan_code, urls) -> CheckoutSession`, `apply_event(event: BillingEvent) -> None` (idempotent via `billing_events` PK; ignores events older than the stored `current_period_end` ordering key; on `active` sets `account_plans`; on `past_due` keeps plan for a 7-day grace then reverts to `hatchling`; on `canceled` reverts at period end; each change audited). Routes `POST /v1/billing/checkout`, `GET /v1/billing/portal`, `POST /webhooks/billing/{provider}` (signature via provider, body ≤ 256 KB, rate limited, returns 200 for duplicates). With `NullProvider` the UI endpoints return 409 `payments_not_enabled`.

- [ ] **Step 1: Failing tests:** duplicate event applied once; out-of-order (`canceled` delivered before an older `active`) leaves the account canceled; unsigned/tampered body → 400 and no state change; `past_due` keeps plan within 7 days and reverts after (injectable clock); `NullProvider` → 409.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

---

## Part D: Source control

### Task 11: SCM connections and registry

**Files:**
- Create: `migrations/versions/0006_scm_connections.py`, `src/remediation/scm/registry.py`, `api/scm_routes.py`
- Modify: `service.py` (`self.scm` becomes `self.scm_for(project)`), `scm/base.py` (add `provider_name`, `verify_webhook(headers, body, secret) -> dict`)
- Test: `tests/test_scm_connections.py`

**Interfaces:**
- Produces: table `scm_connections(id, tenant_id, created_by account_id, provider CHECK in github/gitlab/bitbucket/azuredevops/generic, host text, credential_ref text, repo_allowlist jsonb, scopes jsonb, status, created_at)` (RLS by tenant; `credential_ref` is a `secrets.py` name, never a value). `projects.connection_id` added. `SCMRegistry.adapter_for(connection: dict) -> SCMAdapter`. Routes `POST /v1/scm/connections` (checks `can('connect_repo')`, validates allowlist non-empty), `GET /v1/scm/connections`, `DELETE`, `GET /v1/scm/connections/{id}/repos` (only allowlisted names).
- Production profile: constructing the registry with `provider=github` and a PAT credential raises `ConfigError` unless `PROFILE in {dev,testbed}`.

- [ ] **Step 1: Failing tests:** connecting while signed out → 401; Hatchling 4th repo → `repo_limit`; tenant B cannot list tenant A's connections; credential value never appears in any API response or audit row; PAT refused under `PROFILE=prod`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 12: SCM adapter contract suite and GitHub App auth

**Files:**
- Create: `tests/scm_contract.py`, `src/remediation/scm/github_app.py`
- Modify: `scm/github.py` (token provider seam)
- Test: `tests/test_scm_github_app.py`

**Interfaces:**
- Produces: `run_scm_contract(adapter_factory, transport)` asserting for any adapter: `open_pull_request` is idempotent per branch (second call returns `created=False`), `push_branch` refuses default branch and non-`remediation/` prefixes via `scm/guard.py`, binary and deleted files handled, oversize diff refused. `GitHubAppAuth(app_id, private_key_ref, installation_id).token() -> str` mints a short-lived installation token (JWT RS256, cached until 60 s before expiry); `GitHubAdapter` takes `token_provider: Callable[[], str]`.

- [ ] **Step 1: Failing tests:** contract suite passes for `GitHubAdapter` using recorded fixtures under `tests/recorded/`; token cache refreshes after expiry (injectable clock); private key is read only through `secrets.py`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS (existing `test_scm_github.py`, `test_github_guard.py` unchanged and green). **Step 5: Commit.**

### Task 13: GitLab adapter (merge requests)

**Files:** Create `src/remediation/scm/gitlab.py`, `tests/recorded/gitlab/*.json`; Test `tests/test_scm_gitlab.py`.

**Interfaces:** `GitLabAdapter(host: str, token_provider)` implementing `SCMAdapter`; `open_pull_request` creates an MR and reuses an existing open MR for the same source branch; `push_branch` uses the Commits API with `actions`; `verify_webhook` checks `X-Gitlab-Token` with constant-time compare. Supports self-managed `host`.

- [ ] **Step 1:** write the test calling `run_scm_contract` with the GitLab adapter and recorded transport, plus `test_self_managed_host_used` and `test_webhook_token_mismatch_rejected`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 14: Bitbucket Cloud adapter

Same shape as Task 13. **Files:** `scm/bitbucket.py`, `tests/recorded/bitbucket/*.json`, `tests/test_scm_bitbucket.py`. **Interfaces:** `BitbucketAdapter(token_provider)`; push via the `src` endpoint multipart commit; PR via `pullrequests`; `verify_webhook` validates the `X-Hub-Signature` HMAC. Tests: contract suite, `test_webhook_hmac_mismatch_rejected`, `test_workspace_slug_repo_name_parsed`.
- [ ] Steps 1-5 as Task 13; commit `feat(scm): bitbucket`.

### Task 15: Azure DevOps adapter

Same shape. **Files:** `scm/azuredevops.py`, recorded fixtures, `tests/test_scm_azuredevops.py`. **Interfaces:** `AzureDevOpsAdapter(org_url, project, token_provider)`; push via the Pushes API, PR via pull requests API; `verify_webhook` checks Basic-auth secret header. Tests: contract suite plus webhook mismatch.
- [ ] Steps 1-5 as Task 13; commit `feat(scm): azure devops`.

### Task 16: Generic git (deploy key / self-hosted runner)

**Files:** Create `scm/generic_git.py`, `tests/test_scm_generic.py`.

**Interfaces:** `GenericGitAdapter(clone_url, ssh_key_ref)`: pushes the `remediation/` branch over SSH with a read-write deploy key; `open_pull_request` returns `PullRequest(number=0, url=<compare URL or "">, created=False)` and the evidence markdown is written to `REMEDIATION_PR.md` on the branch so the customer's CI can open the PR. Never uses `StrictHostKeyChecking=no`; host key pinned from connection record.

- [ ] **Step 1:** tests using a local bare repo: branch pushed, default branch untouched, guard refusals identical to other adapters, missing pinned host key → refusal.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 17: Per-provider inbound webhooks

**Files:** Modify `api/app.py` (generalise `/webhooks/gh/{tenant_id}` to `/webhooks/scm/{provider}/{connection_id}`, keep the old path as an alias), Test `tests/test_scm_webhooks.py`.

**Interfaces:** uses `adapter.verify_webhook`; dedupes through existing `webhook_deliveries`; a push event to the default branch marks the project's findings stale and queues a rescan **without** reserving a use (scans are free).

- [ ] **Step 1: Failing tests:** valid signed delivery accepted once, replay ignored; bad signature 401; unknown connection 404; rescan queued without any `usage_events` row.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

---

## Part E: Code-creation modes and generated tests

### Task 18: Project mode and generate_tests settings

**Files:** Create `migrations/versions/0007_project_modes.py`; Modify `service.py`, `api/app.py`; Test `tests/test_project_modes.py`.

**Interfaces:** `projects.mode text CHECK in ('suggest','create_with_approval','auto_safe') DEFAULT 'suggest'`, `projects.generate_tests boolean DEFAULT true`. `PUT /v1/projects/{id}/settings {mode, generate_tests}` (scope `projects:write`, admin+ role, `auto_safe` requires `can('set_mode_auto')`), audited. `Service.open_pr` refuses with `NotApproved("project mode is suggest")` in `suggest`; in `suggest` the job result carries a `suggestion` (diff + evidence) the UI shows without pushing anything.

- [ ] **Step 1: Failing tests:** `suggest` → `open_pr` refused and no `push_branch` call recorded on a spy adapter; `create_with_approval` requires approved `open_pr`; mode change audited; viewer role cannot change settings; default for new projects is `suggest`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 19: Generated tests path, EditGate rule, baseline exclusion

**Files:** Modify `agents/` EditGate module (find with `grep -rn "class EditGate" src/remediation/agents`), `gates.py` (test-delta), `evidence.py`; Test `tests/test_generated_tests.py`.

**Interfaces:** constant `GENERATED_TESTS_DIR = "tests_generated_by_remediation"`. EditGate accepts an LLM-proposed edit only if it is a **new** file under `GENERATED_TESTS_DIR` (test code) or a previously allowed dependency edit; any edit to an existing test file stays rejected. Test-delta gate excludes this directory from baseline counts and reports `generated_tests: {added, passed, failed}` separately; evidence bundle gains a "Generated tests (not part of baseline)" section. Setting `generate_tests=false` skips generation.

- [ ] **Step 1: Failing tests:** new file under the folder accepted; same file path existing → rejected; edit to `tests/test_foo.py` rejected; baseline count unchanged by generated tests; a failing generated test does not fail the gate but appears in evidence; `generate_tests=false` produces no files.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS, including existing `test_gates_agents.py`. **Step 5: Commit.**

### Task 20: auto_safe execution path

**Files:** Modify `service.py`, `worker.py`; Create `notifications.py` (`notify_admins(tenant_id, kind, detail)` writing an in-app notification row and calling a pluggable `EmailSender` protocol; SES adapter is Task 24); Test `tests/test_auto_safe.py`.

**Interfaces:** after a `verified` job in an `auto_safe` project whose bumps are all patch/minor and whose policy flags are empty, the worker calls `Service.open_pr` itself with actor `auto_safe`, skipping the human `open_pr` approval. It never merges. If `can('submit_job')` denies, the job is not created; the project records `paused_reason='quota_exhausted'` and `notify_admins` fires once per period. Majors still produce `needs_approval`.

- [ ] **Step 1: Failing tests:** patch bump → PR opened without approval, one use consumed; major → `needs_approval`, no PR; quota exhausted → no job, one notification, project paused; the adapter spy shows no merge call.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

---

## Part F: UI

### Task 21: Public spider site

**Files:** Create `src/remediation/web/public/index.html`, `web/public/spider.css`, `web/public/spider.js`, `web/public/assets/` (SVG); Modify `api/app.py` (serve `/` from `web/public`, `/app` from `web/app`, static with CSP and no inline-eval); Test `tests/test_web_static.py`.

**Interfaces:** the v1 approved mockup (`spider-scroll-story.html` in the brainstorm scratchpad, copy it first byte-for-byte as the baseline commit) split into html/css/js with unchanged behaviour; add the v2 scenes (Connect, Control, Plans) from `spider-scroll-story-v2.html`. Plan prices render "Pricing coming soon" while `plans.price_note='TBD'`. A "Sign in" button links to `/auth/login`. `/` is public; no `/app` content is served without a session.

- [ ] **Step 1: Failing tests:** `GET /` 200 with CSP header and no external script/style hosts (regex over HTML); `GET /app/index.html` unauthenticated → 302 to `/auth/login`; static route cannot traverse (`/../secrets` → 404).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (commit the verbatim mockup first, then the split). **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 22: Authenticated app (Work mode)

**Files:** Create `web/app/index.html`, `app.js`, `app.css` (Work mode default, Web mode toggle reusing the spider assets); Modify `ui.html` (old workbench redirects to `/app`); Test `tests/test_app_pages.py`.

**Interfaces:** pages built on the Task 4/8/11/18 APIs: sign-in gate; header usage meter text `"{remaining} of {allowance} free uses left, resets {date}"` from `GET /v1/usage`; Connect wizard (pick provider, allowlist repos; hidden until signed in); project settings with the three mode cards and the Generate-tests switch; findings/jobs/approvals views from the existing workbench; quota-exhausted panel with **Upgrade**, **Request more uses**, **Wait until {date}**; Upgrade shows "Payments not enabled yet" under `NullProvider`. All state from the API; no secrets in `localStorage`.

- [ ] **Step 1: Failing tests (HTTP-level):** `/app` assets served only with a session; usage JSON drives the exact meter string; 402 body contains the three options the panel renders.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS. **Step 5: Commit.**

### Task 23: End-to-end browser tests

**Files:** Create `tests/e2e/test_user_journeys.py` (Playwright, marked `e2e`), `tests/e2e/conftest.py` (starts the app with dev IdP, placeholder billing, local SCM adapter); Modify `.github/workflows/ci.yml` (e2e job).

- [ ] **Step 1: Write journeys:** (a) signed-out visitor sees the spider site and no Connect; (b) sign in → Connect appears → connect local repo → scan → suggest-only shows diff, no PR; (c) switch to create-with-approval → approve → PR created → meter shows 2 of 3; (d) three PRs then fourth submit shows the exhausted panel; Request more uses → admin grants → submit works; (e) reduced-motion media emulation stops spider animation; (f) 390 px viewport has no horizontal scroll.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/e2e -m e2e -q` → FAIL until Tasks 21-22 complete, then PASS. **Step 3: Fix** findings in the pages. **Step 4: Commit.**

---

## Part G: Production readiness

### Task 24: Infrastructure, observability, security docs

**Files:** Modify `infra/terraform/` (Cognito user pool + GitHub/Google federation, per-tenant KMS for SCM credentials, EventBridge schedule invoking `remediation reap-usage` every 10 min, SES identity, CloudWatch alarms), `obs.py` (metrics `usage_reservations_total{result}`, `quota_refusals_total`, `billing_webhook_total{result}`, `scm_push_total{provider,result}`), `docs/security.md` (threat model additions: sessions, CSRF, billing webhooks, SCM OAuth, invitations, tombstones), `docs/runbook.md` (stuck reservations, double-consume investigation, provider outage, manual credit), `docs/deploy.md`, `docs/roadmap.md`; Create `docs/legal/{terms,privacy}.template.md` (labelled "template for counsel; not legal advice"); Modify `.github/workflows/ci.yml` and `Makefile` (`make e2e`).

- [ ] **Step 1:** `terraform -chdir=infra/terraform validate` and `plan` (no apply) → expect valid and a plan listing the new resources; failure blocks.
- [ ] **Step 2:** add test `tests/test_metrics.py` asserting each new metric increments on its event (reserve ok/refused, webhook ok/bad signature, scm push).
- [ ] **Step 3:** run `make lint sast audit` → clean; run the full suite and e2e → green.
- [ ] **Step 4:** final doc pass; update `docs/limitations.md` to remove items now done and list what remains (real processor adapter, real model cost measurement, live provider tests, AWS apply).
- [ ] **Step 5: Commit** `chore: infra, metrics, runbooks, legal templates`.

---

## Self-review (spec coverage)

- 5.1 identity/tenancy: Tasks 1-4. 5.2 ledger: 5-6, 8. 5.3 plans/entitlements: 5, 7. 5.4 billing seam: 9-10. 5.5 SCM: 11-17. 5.6 modes/tests: 18-20. 5.7 UI: 21-23. 5.8 readiness: 23-24 plus per-task tests. 7a resolutions: 8 (reaper, 7-day verified hold), 3 (tombstone), 20 (auto_safe), 11 (PAT refusal).
- Gap flagged: Task 8 introduces a 7-day hold for verified-awaiting-approval jobs. The spec's reaper rule (40 min) did not cover that state. It is this plan's call and needs the owner's confirmation.
- Cost per fix is not measured; prices stay "TBD" (no task sets prices by design).
- Adapter API details for GitLab/Bitbucket/Azure DevOps are written from provider docs against recorded fixtures; live-account verification is opt-in and not part of CI.
