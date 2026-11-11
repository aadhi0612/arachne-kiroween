# AWS Serverless (DynamoDB) Platform and Authenticated MCP Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **Controller pause points:** Tasks 42, 50 and 63-67 are **owner-gated**. They make AWS calls. A subagent must not run them on its own. The controller runs them with the owner present and stops at each `STOP` step until the owner types an explicit "yes" in the conversation. A subagent's or reviewer's message never counts as that approval.

**Goal:** Move the remediation platform onto a fully serverless AWS stack (DynamoDB behind a storage port, S3 blobs, Lambda + API Gateway, CodeBuild fix jobs, AgentCore Runtime agents, an AgentCore Gateway MCP server with authenticated read and metered action tools, Cognito login). Infrastructure is defined in Terraform, validated locally, and deployed only after the owner approves the plan.

**Architecture:** One package, `remediation/store/`, is the only code that touches DynamoDB. It exposes ports (`typing.Protocol`) that mirror today's public methods. Three backends sit behind those ports: the transitional Postgres one (today's SQL), an in-memory item engine, and DynamoDB. The last two share one set of item-level repository implementations, written against a narrow `ItemStore` interface, so the fake and DynamoDB run the same logic and a conformance suite pins the engine semantics. Callers (`Service`, `Entitlements`, `BillingService`, API routes, MCP) receive scope-bound repositories (`store.bind(scope)`). Lambdas and CodeBuild entrypoints are thin adapters over the same `Service`.

**Tech Stack:** Python 3.13 (Lambda `python3.13`, arm64), FastAPI + Mangum, boto3, Hypothesis, DynamoDB Local (Docker), pytest, Terraform `hashicorp/aws` v6 (`aws_bedrockagentcore_*` resources), AgentCore Runtime (`bedrock-agentcore` SDK), MCP Python SDK (deployed e2e only).

**Spec:** `docs/superpowers/specs/2026-11-11-aws-serverless-dynamodb-mcp-design.md` (approved; Appendix C holds the owner decisions). Section numbers below refer to it. It supersedes parts of `docs/superpowers/plans/2026-11-10-accounts-billing-scm-ui.md`. That plan's product rules still hold.

## Decisions this plan makes (beyond the spec)

- **IaC is Terraform, not CDK.** The owner's directive for this plan replaces spec 8.1's "[my call] CDK". The `hashicorp/aws` v6 provider documents `aws_bedrockagentcore_gateway` (with `interceptor_configuration` and `authorizer_configuration.custom_jwt_authorizer`), `_gateway_target`, `_agent_runtime`, `_oauth2_credential_provider`, `_workload_identity`, `_api_key_credential_provider` and `_token_vault_cmk`. I checked their docs pages in the provider repository on 2026-11-11. The spec 8.2 stack split carries over as Terraform modules under `infra/terraform/serverless/`. The existing `infra/terraform/` (RDS/VPC, never applied) is left alone until Task 67.
- **The fake and DynamoDB share repository code** (described under Architecture). This replaces spec P2-P6/D2-D6 pairs with one task per port that runs the port contract on all three backends.
- **Scope binding:** `Store.bind(scope) -> Repos`. Repository methods keep today's signatures, and the item backend refuses any id outside the bound scope with `ScopeViolation`, which callers map to `not_found`.
- **No new Alembic migrations.** Features without a Postgres table (SCM connections) are `Unsupported` on the Postgres backend. Project `mode`/`generate_tests` live in the existing `projects.params` jsonb on Postgres.
- **AWS SDK placement:** data-plane clients (DynamoDB, S3, STS for data credentials) live in `remediation/store/`. Other AWS clients (CodeBuild, AgentCore Runtime/Identity, SES, Cognito admin) live in a new `remediation/aws/` package. `secrets.py` keeps its existing client.
- **Q3 (MCP approval tool) is not built.** Approvals stay human in the web UI. `approval_decide` is not implemented (YAGNI until the owner answers). **Q11:** `advisory_explain` is free and rate-limited, as the spec defaults.
- **Login (Appendix C):** Cognito email + Google only. No GitHub OIDC shim. GitHub is a GitHub App repo connection (old Task 12).

## Global Constraints

- Product rules unchanged: one use = one PR created; **3 free per person per UTC calendar month**; allowance/plan belong to the person; at the limit: pay, request more, or wait; placeholder payment provider only.
- The existing suite (**459 tests collected at `ac2586a`**) plus `ruff`, `bandit` and `pip-audit` stay green after every task. The Postgres adapter stays until Task 67 (owner approval, Q7).
- AWS account `471112802887`, region `us-east-1`, default profile. **No spend cap**: the budget is alert-only (no `aws_budgets_budget_action`).
- S3 holds blobs (evidence bundles, diffs, raw OSV, sandbox logs, audit anchors). DynamoDB holds every record and the blob pointer (Appendix C).
- Fix jobs run in CodeBuild, one build per job, using the existing `DockerSandbox` + egress proxy. AgentCore Runtime hosts only the LLM agents. Code Interpreter is never used as the gate sandbox (Appendix C).
- Tables: `arachne-<env>-{main,ledger,billing,audit,advisories}`, on-demand, PITR on, deletion protection on, SSE-KMS. Keys are `PK`/`SK`, with GSIs `GSI1PK/GSI1SK`, `GSI2PK/GSI2SK` (`main` adds `GSI3PK/GSI3SK`). No LSIs (spec 1.1).
- Transactions: at most 100 items, no two actions on one item, and no conditional writes on indexes (spec 1.4). `ClientRequestToken = uuid5(job_id, op, attempt_no)`.
- Optimistic retry budget: **25 attempts** with jitter, then `Busy` (HTTP 503 + `Retry-After`). Never `quota_exhausted` by mistake, and never a fourth use.
- `dynamodb`, `Table(`, `TransactWriteItems` and `transact_write_items` must not appear outside `remediation/store/`. `boto3` is allowed only in `remediation/store/`, `remediation/aws/` and `remediation/secrets.py` (enforced by Task 25's lint test).
- Reads never trust TTL deletion: every read of a TTL'd item (session, invite token, tombstone, nonce, rate bucket) compares its own expiry or period.
- **Credentials:** never printed, logged, committed or passed as Terraform variables or outputs. Commands never echo them: no `aws configure get`, no `env | grep AWS`, no `cat ~/.aws/*`. Secret values are created by the **owner** (`aws secretsmanager put-secret-value`) and referenced by name. Plan files, state and `.terraform/` are never committed (`.gitignore`).
- Terraform before the gated tasks: `terraform init -backend=false`, `validate` and `fmt -check` only. `plan`/`apply`/`destroy` happen only inside owner-gated tasks, and apply only applies the exact saved plan file the owner approved.
- Every gated AWS step first checks that `aws sts get-caller-identity --query Account --output text` equals `471112802887` and aborts otherwise. Plan files are written to the scratchpad, never into the repo.
- MCP scopes: `arachne-mcp/advisories.read`, `arachne-mcp/repos.read`, `arachne-mcp/fix.submit`, `arachne-mcp/pr.open`. Error codes: `quota_exhausted`, `payments_not_enabled`, `not_a_member`, `org_frozen`, `feature_locked`, `repo_limit`, `not_found`, `not_approved`, `rate_limited`, `busy`.
- New third-party dependencies are pinned in `requirements.lock` and pass `pip-audit`.
- Test command form: `.venv/bin/python -m pytest remediation-framework/tests/<file> -q`. Docker-dependent tests carry the marker `needs_docker` and skip cleanly when Docker is absent.

## Review Focus

1. **Retry budget exhausted under contention:** a person whose counters keep changing gets `Busy` (HTTP 503, `Retry-After`), never `quota_exhausted` and never an extra reservation. Pinned in Task 30 (`test_retry_budget_exhaustion_raises_busy_not_quota`) and Task 38 (`test_busy_maps_to_503_retry_after`).
2. **Forged or replayed MCP context:** a client-supplied `_ctx`, a stale `iat`, a reused nonce, or arguments changed after signing are all rejected by the target, and the target fails closed when the signature key is missing. Pinned in Task 51 (`test_target_rejects_*`) and Task 53 (`test_interceptor_strips_client_ctx`).
3. **Cross-scope ids:** under A's scope, B's project/job/connection/request/session ids return `not_found` on every port method and on every MCP tool, and B's items are byte-identical before and after. Pinned in Task 40 and Task 52 (`test_tools_refuse_other_tenant_ids`).
4. **Sandbox reaching the credentials endpoint:** `169.254.170.2`, any `169.254.0.0/16` or `fe80::/10` address, and a hostname that resolves to one are all refused by the egress proxy inside the CodeBuild job. Pinned in Task 47 (`test_proxy_refuses_link_local*`).
5. **Expired but not yet deleted TTL items:** an expired session, invite token, tombstone from an older period, or nonce is treated as absent. Pinned in Task 28 (`test_stale_tombstone_ignored`), Task 29 (`test_expired_session_not_returned_before_ttl_delete`) and Task 53 (`test_expired_nonce_item_still_rejects_reuse_within_window`).

## Spec task IDs -> plan tasks

| Spec 10.4 | Plan | Spec 10.4 | Plan | Spec 10.4 | Plan |
|---|---|---|---|---|---|
| P1 | 25, 26, 28 | D1 | 27 | C1 | 45 |
| P2 + D2 | 28, 29 | D7 | 37 | C2 | 47 |
| P3 + D3 | 30, 31 | D8 | 40, 41 | C3 | 48 |
| P4 + D4 | 32 | S3 | 42 | C4 | 49 |
| P5 + D5 | 33 | T11 | 43 | S1 | 50 |
| P6 + D6 | 34, 35 | T18 | 44 | M1, M2, M3 | 51, 52, 53 |
| (repos for projects, findings, sync, webhooks) | 36 | S2 | 46 | A1 | 54 (code), 56 (infra) |
| P7 | 38, 39 | I1, I2, I3, I4 | 55, 57, 58, 59 | O1 | 60, 61 |
| E1 | 62 (harness), 65 (run) | (preflight, deploys) | 63, 64, 66 | X1 | 67 |

## Old plan (2026-11-10) Tasks 11-24: disposition and execution order

Tasks 1-10 of the old plan are done (commits up to `a3178db`). The remaining old tasks:

| Old task | Disposition |
|---|---|
| 11 SCM connections | **Superseded by Task 43** (ports, no migration; `0006_scm_connections.py` is void because `0006_job_account` exists) |
| 12 SCM contract + GitHub App | **Unchanged** (GitHub App key via `secrets.py`, Appendix C) |
| 13-16 GitLab, Bitbucket, Azure DevOps, generic git | **Unchanged** |
| 17 Per-provider webhooks | **Unchanged in logic**; dedupe goes through `WebhookDeliveryRepo` (Task 36); Task 45 wraps it as the `scm-webhook` Lambda |
| 18 Project modes | **Superseded by Task 44** (ports; `0007_project_modes.py` is void because `0007_billing` exists) |
| 19 Generated tests | **Unchanged** |
| 20 auto_safe | **Re-targeted:** implements `NotificationRepo` (port from Task 25) on the item backend + `remediation/aws/ses.py: SesEmailSender(client, from_address)` implementing `EmailSender.send(to: str, subject: str, body: str) -> None`; the rest unchanged |
| 21, 22 Public site, app | **Unchanged code**; production hosting is Amplify (Task 59); the API's `/app` session gate stays |
| 23 E2E browser tests | **Re-targeted:** local journeys run with `REMEDIATION_STORE=memory`; the deployed half runs in Task 65 |
| 24 Infra/obs/docs | **Superseded** by Task 45 (EMF metrics), Tasks 55-60 (Terraform), Task 61 (docs, runbooks, legal templates) |

**Execution order (unambiguous):**
1. 25 -> 42 (storage, wiring, isolation; 42 is gated).
2. 43, then old 12, 13, 14, 15, 16, 17.
3. 44, then old 19, then old 20 (re-targeted).
4. Old 21, then old 22.
5. 45 -> 49; 50 (gated); 51 -> 54; 55 -> 62.
6. Old 23 (local half).
7. Gated: 63, 64, 65, 66, 67.

---

## Part 1: Storage port and backends

### Task 25: Store package: scopes, errors, ports, lint guard

**Files:**
- Create: `remediation-framework/src/remediation/store/__init__.py`, `store/scopes.py`, `store/errors.py`, `store/ports.py`
- Test: `remediation-framework/tests/test_store_ports.py`, `remediation-framework/tests/test_store_lint.py`

**Interfaces:**
- Produces (`store/scopes.py`): frozen dataclasses `TenantScope(tenant_id: str, account_id: str | None = None)`, `PersonScope(account_id: str)`, `PreAuthScope()`, `SystemScope(purpose: str)`; `Scope = TenantScope | PersonScope | PreAuthScope | SystemScope`.
- Produces (`store/errors.py`): `StoreError(Exception)`; `ScopeViolation(StoreError)`; `ConditionFailed(StoreError)`; `TransactionConflict(StoreError)` with `reasons: list[str | None]`; `Busy(StoreError)` with `retry_after_s: int`; `Unsupported(StoreError)`.
- Produces (`store/ports.py`): Protocols whose method names and signatures are copied from today's classes: `AccountRepo` (AccountStore's public methods, plus one method per distinct SQL statement in `metering/entitlements.py`, named after its private helper without the underscore: `is_member`, `owned_tenants`, `count_owned`, `seats`, plus `account_by_identity`, `account_by_email`), `SessionRepo` (SessionStore), `UsageLedger` (Ledger), `JobQueue` (Queue, plus `claim_specific(tenant_id, job_id, owner, lease_seconds=300) -> dict | None`), `ApprovalRepo` (`insert(tenant_id, job_id, kind, requested_by) -> bool`, `decide(tenant_id, job_id, kind, status, actor, note) -> bool`, `reopen(tenant_id, job_id, kind) -> bool`, `list(tenant_id, status) -> list[dict]`, `get(tenant_id, job_id, kind) -> dict | None`), `TenantRepo` (`create_tenant`, `list_tenants`, `meta(tenant_id) -> dict | None`), `ProjectRepo` (`add_project`, `projects`, `get(tenant_id, project_id)`, `by_repo(tenant_id, repo)`, `update_settings(tenant_id, project_id, mode: str, generate_tests: bool) -> None`), `ConnectionRepo` (`create(tenant_id, conn: dict) -> str`, `list(tenant_id)`, `get(tenant_id, conn_id)`, `delete(tenant_id, conn_id) -> bool`), `FindingRepo` (`upsert(tenant_id, project_id, finding: dict) -> None`, `list(tenant_id, project_id=None, severity_min=None, limit=100, cursor=None) -> tuple[list[dict], str | None]`), `PlanRepo`, `BillingRepo` (Task 33), `AuditLog` (Task 35), `AdvisoryRepo` (Task 37), `SyncRunRepo` (`record`, `last`, `status`), `WebhookDeliveryRepo` (`first_seen(tenant_id, delivery_id) -> bool`), `RateLimiter` (`take(account_id: str, bucket: str, per_minute: int, per_day: int | None = None) -> bool`), `NotificationRepo` (`add(tenant_id, kind, detail) -> str`, `list(tenant_id, limit=50) -> list[dict]`), `BlobStore` (Task 34), and `EmailSender` (`send(to, subject, body) -> None`).

- [ ] **Step 1: Write failing tests.** `test_scopes_are_frozen_and_hashable`; `test_every_port_method_matches_legacy_signature` (for each `(Protocol, legacy class)` pair, `inspect.signature` of every legacy public method equals the Protocol's); `test_store_lint` (walks `src/remediation`, fails if `dynamodb`, `Table(`, `TransactWriteItems` or `transact_write_items` occurs outside `store/`, or `import boto3`/`from boto3` occurs outside `store/`, `aws/` or `secrets.py`; it passes today).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_ports.py remediation-framework/tests/test_store_lint.py -q`. Expected: FAIL (no `remediation.store`).
- [ ] **Step 3: Implement** the three modules. Protocols only, no logic.
- [ ] **Step 4: Run** the two files (PASS) and then the full suite (459 still green).
- [ ] **Step 5: Commit** `feat(store): scopes, errors, storage ports, lint guard`.

### Task 26: ItemStore interface, in-memory engine, conformance suite

**Files:**
- Create: `store/items.py`, `store/memory_items.py`
- Test: `remediation-framework/tests/itemstore_conformance.py` (importable suite), `remediation-framework/tests/test_memory_items.py`

**Interfaces:**
- Produces (`store/items.py`): `ItemKey(table: str, pk: str, sk: str)`. Condition nodes `Exists(attr)`, `NotExists(attr)`, `Eq`, `Ne`, `Lt`, `Le`, `Gt`, `Ge` (attr, value), `In(attr, values)`, `BeginsWith(attr, prefix)`, `And(*c)`, `Or(*c)`, `Not(c)`. Update ops `Set(attr, value)`, `Add(attr, n)`, `Remove(attr)`. Actions `Put(key, item, cond=None)`, `Update(key, ops, cond=None)`, `Delete(key, cond=None)`, `Check(key, cond)`. `Page(items: list[dict], next: dict | None)`. `class ItemStore(Protocol)` with `get(key, consistent=True) -> dict | None`, `query(table, pk, *, index: str | None = None, sk_prefix=None, sk_lt=None, sk_le=None, sk_between=None, forward=True, limit=None, start=None, count_only=False) -> Page`, `write(action) -> None` (raises `ConditionFailed`), `transact(actions: list, token: str | None = None) -> None` (raises `TransactionConflict`), `transact_get(keys: list[ItemKey]) -> list[dict | None]`.
- Produces (`store/memory_items.py`): `MemoryItemStore(index_attrs: dict[str, list[str]])`. It uses one global lock. Transactions are all-or-nothing, raise `ValueError` for more than 100 actions or two actions on one key, and raise `TransactionConflict` (with a reason per action) when any condition fails. GSIs are sparse projections on `GSInPK/GSInSK`. Sort keys compare in **byte order**. TTL items are never auto-deleted.
- Produces (`itemstore_conformance.py`): `run_conformance(factory: Callable[[], ItemStore])`.

- [ ] **Step 1: Write the conformance suite and run it on memory:** `put_if_not_exists_twice_fails`; `transact_all_or_nothing` (a failing third Check leaves the first two Puts absent); `transact_rejects_two_actions_one_item`; `transact_rejects_101_actions`; `update_add_and_condition_on_version`; `gsi_sparse_only_items_with_attr`; `query_sk_byte_order` (`"IDENT#github#10" < "IDENT#github#9"` and `"IDENT#github#9" < "IDENT#google#1"`); `query_desc_limit_and_start_pagination`; `count_only`; `ttl_item_still_returned_after_expiry`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_memory_items.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `items.py` and `memory_items.py`.
- [ ] **Step 4: Run** it again. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): ItemStore interface, in-memory engine, conformance suite`.

### Task 27: Table schema, key builders, DynamoDB ItemStore, DynamoDB Local fixture

**Files:**
- Create: `store/schema.py`, `store/keys.py`, `store/dynamo_items.py`, `infra/terraform/serverless/modules/data/tables.json` (generated)
- Modify: `remediation-framework/tests/conftest.py` (fixture `dynamodb_local`, marker `needs_docker`), `pyproject.toml` (register markers)
- Test: `remediation-framework/tests/test_dynamo_items.py`, `remediation-framework/tests/test_store_schema.py`

**Interfaces:**
- Consumes: Task 26 `ItemStore`, `run_conformance`.
- Produces (`store/schema.py`): `TableDef(logical: str, gsis: tuple[str, ...], stream: str | None, ttl_attr: str = "ttl")`; `TABLES: dict[str, TableDef]` per spec 1.1 (main: GSI1-3, stream `NEW_AND_OLD_IMAGES`; ledger: GSI1; billing: GSI1; audit: stream; advisories: GSI1, stream); `table_name(env: str, logical: str) -> str` returning `f"arachne-{env}-{logical}"`; `export_terraform(path: Path) -> None`.
- Produces (`store/keys.py`): one function per row of spec 1.2 tables, named `<entity>_key(...) -> ItemKey`, e.g. `tenant_meta_key(t)`, `membership_tenant_key(t, a)`, `email_sentinel_key(email_exact)`, `reservation_key(ek, job_id)`, `counter_keys(ek, ik, period) -> tuple[ItemKey, ItemKey, ItemKey]`, `chain_head_key(chain)`. Also `shard(value: str, n: int = 8) -> int` (stable: sha256 of value mod n) and `period_of(ts: datetime) -> str` (`yyyy-mm`, UTC).
- Produces (`store/dynamo_items.py`): `DynamoItemStore(client, env: str)`. It translates condition and update nodes to expression strings with `#n`/`:v` placeholders, maps `ConditionalCheckFailedException` to `ConditionFailed` and `TransactionCanceledException` to `TransactionConflict(reasons)`, and passes `ClientRequestToken` through.
- Fixture: `dynamodb_local` (session scope) starts `amazon/dynamodb-local` at a pinned tag on a random port and creates the tables from `TABLES`. It uses dummy credentials `AWS_ACCESS_KEY_ID=local`/`AWS_SECRET_ACCESS_KEY=local`, set inside the fixture only. It skips with `needs_docker` when Docker is unavailable. Fixture `item_backend` is parametrised over `memory` and `dynamodb`.

- [ ] **Step 1: Write failing tests.** `run_conformance` on `DynamoItemStore` against `dynamodb_local`. `test_dynamodb_local_supports_transactions` (records the spec's UNVERIFIED fact; on failure the test message tells the controller to route the race tests to the gated `dev` run in Task 65). `test_tables_json_in_sync` (re-export equals the committed file). `test_keys_match_spec_examples` (e.g. `reservation_key("ek","j")` equals `ItemKey("ledger","U#E#ek","R#j")`).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_dynamo_items.py remediation-framework/tests/test_store_schema.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement**, and add `boto3` to `requirements.lock` if it is not already there.
- [ ] **Step 4: Run** the two files (PASS, or a clean skip without Docker), then the full suite.
- [ ] **Step 5: Commit** `feat(store): table schema, key builders, DynamoDB ItemStore, DynamoDB Local fixture`.

### Task 28: Store factory, port contract harness, AccountRepo on items

**Files:**
- Create: `store/factory.py`, `store/postgres.py`, `store/item/__init__.py`, `store/item/accounts.py`
- Test: `remediation-framework/tests/store_contract.py` (importable), `remediation-framework/tests/test_store_accounts.py`

**Interfaces:**
- Consumes: Tasks 25-27.
- Produces (`store/factory.py`): `Repos` dataclass with one attribute per port (`accounts, sessions, tenants, projects, connections, findings, jobs, approvals, ledger, plans, billing, audit, advisories, sync_runs, webhook_deliveries, rate_limits, notifications, blobs`). `class Store(Protocol)` with `bind(scope: Scope) -> Repos`. `open_store(backend: str, **cfg) -> Store` for backend `"postgres" | "memory" | "dynamodb"`; the default comes from env `REMEDIATION_STORE`, and is `postgres` when unset. Repos not yet implemented on a backend raise `Unsupported`.
- Produces (`store/postgres.py`): `PostgresStore(db, salt)` whose `bind` returns today's classes (`AccountStore`, `SessionStore`, `Ledger`, `Queue`, ...) wrapped so that each one honours the scope.
- Produces (`store/item/accounts.py`): `ItemAccountRepo(items: ItemStore, scope: Scope, salt: bytes, clock)`, implementing spec 1.3 (sign-in lookups, the 7-item create Tx, the `_link`/delete race via ConditionCheck, `accept_invitation` Tx, `set_role` with the last-owner guard, `invite` including the `A#<actor>/LIMITS` v-bump in the same Tx per spec 2.5, tombstones checked by period, org names non-unique).
- Produces (`store_contract.py`): `store_backend` fixture parametrised `postgres | memory | dynamodb` and `run_accounts_contract(store)`.

- [ ] **Step 1: Move the behaviour tests.** Port the 30 behaviours of `test_account_store.py` into `run_accounts_contract`, keeping their names. Add `test_identity_sk_order_is_byte_order`, `test_accept_invite_on_frozen_org_does_not_burn_token`, `test_link_vs_delete_race_one_wins` (two threads), `test_concurrent_invites_same_actor_serialised` and `test_stale_tombstone_ignored` (a tombstone item with an older `P#` period is still present and is ignored). `test_store_accounts.py` calls the contract over `store_backend`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_accounts.py -q`. Expected: postgres PASS; memory and dynamodb FAIL.
- [ ] **Step 3: Implement** the factory, the Postgres wrapper and `ItemAccountRepo`. Every key comes from `store/keys.py` and the scope. Any other prefix raises `ScopeViolation`.
- [ ] **Step 4: Run** it again (PASS on all backends), then the full suite.
- [ ] **Step 5: Commit** `feat(store): store factory, contract harness, accounts on items`.

### Task 29: SessionRepo and RateLimiter on items

**Files:**
- Create: `store/item/sessions.py`, `store/item/ratelimit.py`
- Modify: `remediation-framework/tests/store_contract.py`
- Test: `remediation-framework/tests/test_store_sessions.py`

**Interfaces:**
- Consumes: `ItemAccountRepo` (live-profile check), `store_backend`.
- Produces: `ItemSessionRepo(items, scope, clock)` with SessionStore's signatures (`create(account_id) -> tuple[str, str]`, `lookup(raw) -> Session | None`, `revoke(raw) -> bool`, `memberships(account_id)`, `principal(account_id, tenant_header)`) plus `revoke_all(account_id) -> int`. It writes `SESS#<sha256>` and the person-side `A#a/SESS#<hash>` items with TTL expires+1d. `ItemRateLimiter(items, scope, clock)` is a token bucket stored in `A#a/RL#<bucket>` with TTL 1h. `run_sessions_contract(store)`.

- [ ] **Step 1: Write the contract.** Move the session behaviours of `test_sessions_api.py` (create, lookup, revoke, deleted-account lookup returns None). Add `test_expired_session_not_returned_before_ttl_delete`, `test_revoke_all_on_account_delete`, `test_rate_limiter_refills_per_minute` (injected clock: 60/min, 61st refused, allowed again after 1 s), and `test_rate_limiter_per_person_isolated`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_sessions.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(store): sessions and rate limiter on items`.

### Task 30: UsageLedger on items: reserve, consume, release, transfer, status

**Files:**
- Create: `store/item/ledger.py`
- Modify: `remediation-framework/tests/store_contract.py`
- Test: `remediation-framework/tests/test_ledger_conditions.py` (replaces `test_usage_sql.py` for item backends; `test_usage_sql.py` stays until Task 67)

**Interfaces:**
- Consumes: `counter_keys`, `reservation_key`, `period_of`, `PlanRepo.get` (read-only plan lookup; seeded plans in the fake via `seed_plans(items)` from Task 33's `store/item/billing.py`. Until Task 33 lands, the fixture puts Hatchling `included_uses=3` directly), and the account-plan item.
- Produces: `ItemLedger(items, scope, clock, retry_budget: int = 25, jitter: Callable[[int], float])` with Ledger's signatures: `keys_for`, `reserve`, `transfer`, `consume -> bool`, `release`, `mark_awaiting`, `status -> UsageStatus`. Also `reserve_ops(account_id, job_id, now) -> list[action]`, which Task 32's enqueue Tx consumes. Raises `QuotaExhausted(resets_at)`, `JobAlreadySettled` and `Busy(retry_after_s=1)`.

- [ ] **Step 1: Write failing tests** (contract over memory + dynamodb, and postgres where the behaviour already exists): `test_fifty_parallel_reserves_exactly_three_win` (the remainder raise `QuotaExhausted` or `Busy`, the counters show exactly 3 reserved, and no fourth reservation exists); `test_month_boundary_counts_in_reserve_month` (reserve at `2026-12-31T23:59:59Z`, consume at `2027-01-01T00:00:05Z`; December consumed=1, January consumed=0, January remaining 3); `test_union_counting_shared_key` (two accounts sharing an email key share one allowance; inclusion-exclusion holds); `test_retry_same_job_ok_other_state_raises_settled`; `test_consume_after_release_returns_false`; `test_transfer_same_period_net_zero`; `test_transfer_across_period_quota_exhausted_keeps_old`; `test_mark_awaiting_sets_hold_reap_after`; `test_retry_budget_exhaustion_raises_busy_not_quota` (an `ItemStore` wrapper that always conflicts produces `Busy` after 25 attempts and no reservation item).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_ledger_conditions.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** spec 2.1. The reserve is a strongly consistent `transact_get` of the three counters + plan (+ subscription on the overage path), followed by one Tx with version conditions. `ClientRequestToken = uuid5(NAMESPACE_URL, f"{job_id}:{op}:{attempt}")`. The usage guards (`usage_assert_not_future`, scope) are kept as Python checks.
- [ ] **Step 4: Run** it (PASS), plus `test_ledger_concurrency.py` (unchanged, Postgres).
- [ ] **Step 5: Commit** `feat(store): usage ledger on items with union counters and optimistic transactions`.

### Task 31: UsageLedger on items: reaper, requests, grants, overage

**Files:**
- Modify: `store/item/ledger.py`, `remediation-framework/tests/test_ledger_conditions.py`

**Interfaces:**
- Consumes: Task 30; the job item key `job_key(t, j)` from `store/keys.py`.
- Produces: `ItemLedger.reap(now=None, keep=(), max_age=timedelta(minutes=40), hold_age=timedelta(days=7)) -> int` (SystemScope only; queries `REAP#<shard>` for all 8 shards; each item is one Tx with a job ConditionCheck `NOT status=queued AND NOT (status=running AND lease_until > :now)`; `keep` is ignored on items). Also `request_more`, `list_requests`, `grant` and `decline` (SystemScope for `grant`/`decline`/`list_requests`), and `is_overage`.

- [ ] **Step 1: Write failing tests:** `test_reap_releases_stale_reservation_without_live_lease`; `test_reap_keeps_running_job_with_live_lease`; `test_reap_keeps_queued_job`; `test_reap_awaiting_uses_hold_age`; `test_consume_racing_reaper_exactly_one_wins` (threads); `test_one_pending_request_per_person_either_key`; `test_grant_raises_allowance_this_period_only`; `test_grant_refused_from_person_scope`; `test_is_overage_reads_consumed_reservation`.
- [ ] **Step 2: Run** the file. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(store): ledger reaper, usage requests and grants on items`.

### Task 32: JobQueue and ApprovalRepo on items

**Files:**
- Create: `store/item/jobs.py`, `store/item/approvals.py`
- Modify: `store/postgres.py` (`claim_specific` as `UPDATE jobs ... WHERE id=:j AND status='queued' AND run_after<=now()`, with no migration), `remediation-framework/tests/store_contract.py`
- Test: `remediation-framework/tests/test_store_queue.py` (lease-condition versions of `test_db_queue.py` behaviours)

**Interfaces:**
- Consumes: `ItemLedger.reserve_ops`, `backoff()` from `queue.py`, `BlobStore` (optional; when given, `complete` writes the result blob and stores `result_ref`. Until Task 34, `complete` stores `result_summary` only).
- Produces: `ItemJobQueue(items, scope, clock, blobs=None)` with Queue's signatures plus `claim_specific`. `enqueue(...)` runs one Tx with the idempotency sentinel, the job (sparse `GSI1 Q#<shard>`), the tenant-meta ConditionCheck (not frozen) and, when `account_id` is given, `reserve_ops`. `claim`/`claim_specific`, `heartbeat -> bool`, `complete`, `fail` and `reap` follow spec 2.2 and keep tenant `running` in the same Tx. `live_ids()` reads the `LEASE#` index. Also `reconcile_running(tenant_id) -> tuple[int, int]` (stored, actual). `ItemApprovalRepo(items, scope, clock)`.

- [ ] **Step 1: Write failing tests:** `test_claim_respects_tenant_max_concurrency` (max 2, five claims, two win); `test_claim_specific_twice_second_none`; `test_heartbeat_false_after_lease_lost`; `test_fail_backoff_then_dead_and_running_decremented`; `test_lease_reaper_requeues_expired_with_suffix`; `test_enqueue_idempotent_returns_same_job`; `test_enqueue_reserves_in_same_tx` (quota exhausted leaves no job item); `test_enqueue_refused_on_frozen_org`; `test_reconcile_detects_drift`; `test_approval_insert_once_decide_pending_only`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_queue.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS) and `test_db_queue.py` (unchanged).
- [ ] **Step 5: Commit** `feat(store): job queue with leases and approvals on items`.

### Task 33: PlanRepo and BillingRepo on items

**Files:**
- Create: `store/item/billing.py`
- Modify: `billing/service.py` (SQL moves behind `BillingRepo`; the Postgres adapter keeps that SQL in `store/postgres.py`), `cli.py` (`seed-plans --env <env>`: runs `seed_plans` under `SystemScope("seed")`, idempotent), `remediation-framework/tests/store_contract.py`
- Test: `remediation-framework/tests/test_store_billing.py`

**Interfaces:**
- Produces: `PlanRepo` with `get(code) -> dict | None`, `list() -> list[dict]`, `account_plan(account_id) -> tuple[str, int]` (code, v), and `seed_plans(items)`, which writes the plans of migrations 0004/0005/0008. `BillingRepo` with `get_customer(account_id) -> str | None`; `put_customer(account_id, provider, provider_customer_id)`; `record_event(provider, event_id, payload: dict, received_at) -> bool` (True when new, or recorded but unprocessed); `mark_processed(provider, event_id, at)`; `apply_subscription(account_id, provider, event_id, event_ts: datetime, plan_code, status, period_end, effective_plan) -> str` (returns `"applied" | "stale" | "duplicate"`); `expire(now, grace: timedelta) -> int` (SystemScope); `record_invoice(account_id, invoice: dict)` (raises `ScopeViolation` if the `INV#` sentinel belongs to another account); `usage_report(idempotency_key, account_id, qty) -> bool`. Also `order_key(event_ts: datetime, event_id: str) -> str`, giving fixed-width UTC microseconds + `#` + event id.

- [ ] **Step 1: Write failing tests.** Move the repo-level behaviours of `test_billing_service.py`. Add `test_duplicate_event_processed_once`, `test_recorded_unprocessed_event_reprocessed`, `test_out_of_order_canceled_then_older_active_stays_canceled`, `test_equal_timestamp_orders_by_event_id_bytes`, `test_expire_skips_when_reactivation_committed` (an `order_key` change between query and Tx), `test_invoice_sentinel_other_account_refused`, `test_usage_report_idempotent` and `test_seed_plans_idempotent`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_billing.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** spec 2.3/2.4. `BillingService` now takes `BillingRepo` + `PlanRepo` instead of `db`.
- [ ] **Step 4: Run** it, plus `test_billing_service.py` and `test_billing_placeholder.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): plans and billing on items with ordered inbox`.

### Task 34: BlobStore (S3 and memory)

**Files:**
- Create: `store/blobs.py`
- Test: `remediation-framework/tests/test_blobs.py`

**Interfaces:**
- Produces: `class BlobStore(Protocol)` with `put(key: str, data: bytes, *, tenant_id: str | None, content_type: str = "application/json") -> str` (returns the ref `s3://<bucket>/<key>`), `get(ref: str, *, tenant_id: str | None) -> bytes`, and `presign(ref: str, *, tenant_id: str, ttl_s: int = 300) -> str`. `MemoryBlobStore()`. `S3BlobStore(client, bucket: str, kms_key_id: str)` uses `ServerSideEncryption=aws:kms`, `SSEKMSKeyId`, and `SSEKMSEncryptionContext` = base64 JSON `{"tenant_id": t}` when `tenant_id` is set. Keys are `<tenant_id>/...`. A ref whose key does not start with the caller's `tenant_id/` raises `ScopeViolation`. Evidence keys are `evidence_key(tenant_id, job_id) -> f"{tenant_id}/{job_id}.json"`.

- [ ] **Step 1: Write failing tests:** memory round trip; `test_other_tenant_ref_refused`; `test_s3_put_passes_kms_and_encryption_context` (a botocore `Stubber` asserts the exact request params); `test_presign_refuses_other_tenant`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_blobs.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** Wire `ItemJobQueue.complete` so it writes the result to the blob store and keeps `result_ref` + `result_summary` on the item.
- [ ] **Step 4: Run** it, plus `test_store_queue.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): S3 and in-memory blob store with tenant encryption context`.

### Task 35: Per-chain hash-chained AuditLog and S3 anchor

**Files:**
- Create: `store/item/audit.py`, `store/audit_anchor.py`
- Modify: `store/postgres.py` (wrap `Database.audit`/`audit_verify`; the chain argument maps to the single global chain)
- Test: `remediation-framework/tests/test_store_audit.py`

**Interfaces:**
- Produces: `chain_for(tenant_id: str | None, account_id: str | None) -> str` (returns `T#t`, `A#a` or `SYS`). `audit_hash(prev: str, tenant_id, actor, action, resource, detail: dict | None, ts: str) -> str` (sha256 over the fields of spec 2.7, with canonical JSON: sorted keys and `separators=(",", ":")`). `AuditLog` with `append(chain, tenant_id, actor, action, resource=None, detail=None) -> int` (optimistic head Tx with retry budget 25), `verify(chain) -> int` (0, or the first broken seq) and `chains() -> list[str]` (SystemScope). `anchor_heads(audit: AuditLog, blobs: BlobStore, now) -> int` writes `anchors/<chain>/<yyyymmddHH>.json` = `{chain, seq, hash, ts}`. `verify_with_anchor(audit, blobs, chain) -> int`.

- [ ] **Step 1: Write failing tests:** `test_append_increments_seq_and_links_hash`; `test_concurrent_appends_one_chain_no_gaps` (20 threads, seqs 1..20); `test_tampered_entry_detected_at_seq`; `test_entry_put_never_overwrites`; `test_anchor_matches_head`; `test_anchor_mismatch_detected`; `test_person_events_on_person_chain`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_audit.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(store): per-chain audit log with S3 anchors`.

### Task 36: Tenants, projects, findings, sync runs, webhook deliveries, notifications on items

**Files:**
- Create: `store/item/tenants.py`, `store/item/projects.py`, `store/item/findings.py`, `store/item/sync_runs.py`, `store/item/webhooks.py`
- Modify: `remediation-framework/tests/store_contract.py`
- Test: `remediation-framework/tests/test_store_projects.py`

**Interfaces:**
- Produces: item implementations of `TenantRepo`, `ProjectRepo` (`add_project` is one Tx: `REPO#` sentinel + project + `A#actor/LIMITS` v-bump, per spec 2.5; `update_settings` validates `mode in {"suggest","create_with_approval","auto_safe"}`), `FindingRepo` (`upsert` updates only `kev`/`epss` on an existing finding; list via `GSI2 T#t#FIND`), `SyncRunRepo`, and `WebhookDeliveryRepo` (Put `WHD#id` `attribute_not_exists`, TTL 30d). The `DEP#` inventory items are written by `FindingRepo.upsert_inventory(tenant_id, project_id, eco, name, version)` for the fan-out in Task 37. `NotificationRepo` is left to old Task 20.

- [ ] **Step 1: Write failing tests:** `test_repo_unique_per_tenant`; `test_same_repo_two_tenants_ok`; `test_concurrent_connects_same_actor_serialised`; `test_update_settings_rejects_unknown_mode`; `test_finding_upsert_only_updates_kev_epss`; `test_findings_list_severity_desc_paginated`; `test_webhook_delivery_first_seen_once`; `test_sync_runs_last_by_status`; `test_list_tenants_system_only`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_projects.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(store): tenants, projects, findings, sync runs, webhook dedupe on items`.

### Task 37: AdvisoryRepo, feed cursor, VulnStore provider, sync writer

**Files:**
- Create: `store/item/advisories.py`, `vulndb/dynamo_provider.py`
- Modify: `vulndb/store.py` (accept the new provider), `sync/` writer entry (find it with `grep -rn "def write\|def apply" src/remediation/sync`)
- Test: `remediation-framework/tests/test_store_advisories.py`

**Interfaces:**
- Consumes: `Advisory`, `affected_ranges`, `norm_name` (`vulndb/models.py`), `BlobStore`.
- Produces: `AdvisoryRepo` with `put(advisory: Advisory, ingest_ts: datetime, raw: bytes | None) -> None` (per-package items + head + aliases + feed GSI `FEED#<day>#<shard>`; raw goes to S3 when the record exceeds 300_000 bytes); `by_package(eco, name) -> list[Advisory]`; `get(advisory_id) -> Advisory | None` (resolves aliases); `feed(since_cursor: str | None, limit: int, ecosystem=None, severity_min=None) -> tuple[list[dict], str]`; `set_enrichment(cve, kev, epss)`; `affected_tenants(eco, name) -> list[tuple[str, str]]` (SystemScope, `DEP#` GSI); `put_explanation(key: str, body: dict)`/`get_explanation(key) -> dict | None` (items `EXPL#<advisory>#<model>`). `encode_cursor(state: dict) -> str` and `decode_cursor(s: str) -> dict` (base64url JSON, holding the day and the last SK per shard). `DynamoAdvisoryProvider(repo)` implements `vulndb.store.Provider.query`.

- [ ] **Step 1: Write failing tests:** `test_lookup_matches_vulnstore_on_fixture_kb` (load the same fixture advisories into `VulnStore` and into the repo; `lookup` results are equal for every package/version in `fixtures/`); `test_alias_resolves`; `test_feed_cursor_pages_without_gaps_or_dupes` (300 advisories over 3 days and 8 shards, page size 50); `test_bulk_import_uses_modified_day`; `test_oversize_raw_goes_to_blob`; `test_affected_tenants_system_only`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_store_advisories.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** The sync writer rate-limits itself (default 50 writes/s, configurable).
- [ ] **Step 4: Run** it, plus `test_vulndb.py` and `test_sync.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): advisories table repo, feed cursor, DynamoDB VulnStore provider`.

### Task 38: Accounts, sessions, metering and billing callers onto ports

**Files:**
- Modify: `accounts/sessions.py`, `metering/entitlements.py`, `metering/ledger.py` (becomes the Postgres implementation only), `billing/service.py`, `api/auth_routes.py`, `api/usage_routes.py`, `api/billing_routes.py`, `api/app.py` (error mapping)
- Test: `remediation-framework/tests/test_ports_wiring_accounts.py`

**Interfaces:**
- Consumes: `Store.bind`, all repos from Tasks 28-35.
- Produces: `Entitlements(store: Store)` with `can(account_id, action, *, tenant_id=None, now=None) -> Decision` (unchanged contract). The routes get repos from `request.app.state.store.bind(scope)`. API error mapping: `ScopeViolation` -> 404 `{"error":"not_found"}`; `Busy` -> 503 `{"error":"busy"}` with header `Retry-After: <retry_after_s>`.

- [ ] **Step 1: Write failing tests:** the existing `test_entitlements.py`, `test_metering_flow.py` and `test_sessions_api.py` scenarios rerun with `REMEDIATION_STORE=memory` via a parametrised app fixture (no copies of their bodies: parametrise the existing fixtures); `test_busy_maps_to_503_retry_after`; `test_scope_violation_maps_to_404`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_ports_wiring_accounts.py remediation-framework/tests/test_entitlements.py remediation-framework/tests/test_metering_flow.py remediation-framework/tests/test_sessions_api.py -q`. Expected: memory params FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS on postgres and memory), then the full suite.
- [ ] **Step 5: Commit** `refactor: accounts, metering and billing depend on storage ports`.

### Task 39: Service, worker, MCP server, CLI onto ports

**Files:**
- Modify: `service.py`, `worker.py`, `queue.py` (Postgres implementation only), `db.py` (Postgres implementation only), `mcp/server.py`, `cli.py`, `bootstrap.py`, `api/app.py`
- Test: `remediation-framework/tests/test_ports_wiring_service.py`

**Interfaces:**
- Produces: `Service(store: Store, registry, registry_url, kb_root, llm, scm, secrets=None, workspace_root=None, blobs=None, ...)`, replacing the `db`/`queue` arguments. Every method binds `TenantScope(tenant, account_id)` itself. `bootstrap.build_service(env: Mapping[str, str]) -> Service` selects the backend from `REMEDIATION_STORE`. `cli` gains no new commands here.

- [ ] **Step 1: Write failing tests:** `test_api_mcp_e2e.py` parametrised over postgres and memory (fixture only); `test_service_never_imports_db` (`service.py`, `mcp/server.py` and `api/*.py` do not import `remediation.db`); `test_worker_runs_job_on_memory_store`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_ports_wiring_service.py remediation-framework/tests/test_api_mcp_e2e.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full suite. Expected: 459 + new tests, all green.
- [ ] **Step 5: Commit** `refactor: service, worker, MCP and CLI depend on storage ports`.

### Task 40: Cross-tenant and cross-person isolation property tests

**Files:**
- Test: `remediation-framework/tests/test_isolation_properties.py` (replaces the RLS half of `test_accounts_schema.py` for item backends)
- Modify: `requirements.lock` (`hypothesis`)

**Interfaces:**
- Consumes: every item repo; `item_backend` fixture.
- Produces: `snapshot(items: ItemStore, prefixes: list[str]) -> dict` (test helper: all items under the given PK prefixes and GSI keys).

- [ ] **Step 1: Write property tests** (Hypothesis, `max_examples=200` on memory and 25 on dynamodb). The generator builds tenants A and B with people, projects, jobs, findings, approvals, invitations, connections (once Task 43 exists, otherwise skipped), usage reservations, usage requests, sessions and billing items. `test_reads_under_A_never_return_B_items` (every list/get method of every repo bound to A's scopes). `test_writes_under_A_with_B_ids_refused_and_B_unchanged` (each mutating method given B's ids raises `ScopeViolation`, or returns its documented not-found value, and `snapshot(B)` is unchanged). `test_person_vs_person_ledger_billing_sessions`. `test_preauth_scope_cannot_touch_tenant_keys`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_isolation_properties.py -q`. Expected: PASS. Any failure is a real leak: fix it in the owning repo and re-run.
- [ ] **Step 3: Commit** `test(store): cross-tenant and cross-person isolation properties`.

### Task 41: IAM policy documents and scoped credential vendor

**Files:**
- Create: `store/iam.py`, `store/credentials.py`, `infra/terraform/serverless/policies/*.json.tftpl` (generated)
- Test: `remediation-framework/tests/test_iam_policies.py`, `remediation-framework/tests/test_credentials.py`

**Interfaces:**
- Produces (`store/iam.py`): `data_role_policy() -> dict`, `preauth_role_policy() -> dict`, `system_role_policy(job: str) -> dict` for job in `{"ledger_reaper","plan_sweep","queue","billing_webhook","advisory_fanout","audit_append","advisory_sync"}`, and `render_policies(out_dir: Path) -> None`. Templates use the Terraform `templatefile` variables `${account_id}`, `${region}` and `${env}`, never literals. The data role carries exactly spec 3.2's `ForAllValues:StringLike` `dynamodb:LeadingKeys` list. Its index grant is `main/index/GSI2` only.
- Produces (`store/credentials.py`): `ScopedCredentialVendor(sts, role_arn: str, ttl_s: int = 900, clock)` with `credentials_for(tenant_id: str | None, account_id: str, email_key: str, identity_key: str) -> dict` (AssumeRole with `Tags` for the four keys and `TransitiveTagKeys`; cached by the tuple until 60 s before expiry); the `dynamodb` Store from `open_store` uses it in `bind(scope)` when `ARACHNE_SCOPED_CREDENTIALS=1`.

- [ ] **Step 1: Write failing tests:** `test_data_role_leading_keys_exact` (string-equal to spec 3.2's five patterns); `test_data_role_no_system_index_grants`; `test_no_wildcard_actions`; `test_audit_role_has_no_delete`; `test_preauth_role_prefixes_only`; `test_rendered_templates_in_sync`; `test_vendor_caches_per_tuple_and_refreshes` (botocore `Stubber`, injected clock); `test_vendor_never_logs_credentials` (`caplog` holds no `SecretAccessKey` and no `SessionToken` value).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_iam_policies.py remediation-framework/tests/test_credentials.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): least-privilege IAM policy documents and STS session-tag credential vendor`.

### Task 42: Spike S3: LeadingKeys StringLike and GSI behaviour (OWNER-GATED)

**Files:**
- Create: `scripts/spike_leadingkeys.py`, `docs/spikes/s3-leadingkeys.md`

**Interfaces:**
- Consumes: `data_role_policy()` rendered with account `471112802887`, region `us-east-1`, env `dev`.

- [ ] **Step 1: Write** `scripts/spike_leadingkeys.py`. It calls only `iam:SimulateCustomPolicy` with context entries `dynamodb:LeadingKeys` and `aws:PrincipalTag/*` for these cases: own tenant prefix allowed; other tenant denied; `T#a` vs `T#ab` prefix confusion (`T#a*` must not match `T#ab...`, so the spike checks whether tenant ids need a terminator like `T#<id>#`/exact `T#<id>`); GSI2 query own/other; system index denied. It prints only decisions, never credentials.
- [ ] **Step 2: STOP.** Show the owner the exact command and the IAM actions it calls (`sts:GetCallerIdentity`, `iam:SimulateCustomPolicy`). Do not run it without an explicit "yes".
- [ ] **Step 3: Run it** after the owner says yes, and record the results in `docs/spikes/s3-leadingkeys.md`.
- [ ] **Step 4: If any case fails** (for example, prefix confusion), STOP and present the fallback to the owner: give tenant-led partition keys a terminator, `T#<id>#...`, and update `store/keys.py` + policies. Change nothing without the owner's yes.
- [ ] **Step 5: Commit** `docs(spike): LeadingKeys StringLike results`.

---

## Part 2: Features re-targeted from the old plan

### Task 43: SCM connections and registry on ports (replaces old Task 11)

**Files:**
- Create: `store/item/connections.py`, `scm/registry.py`, `api/scm_routes.py`, `aws/__init__.py`, `aws/identity.py`
- Modify: `service.py` (`self.scm` becomes `self.scm_for(project)`), `scm/base.py` (`provider_name`, `verify_webhook(headers, body, secret) -> dict`)
- Test: `remediation-framework/tests/test_scm_connections.py`

**Interfaces:**
- Produces: `ItemConnectionRepo` (item `T#t/CONN#c`; fields `provider` in `github|gitlab|bitbucket|azuredevops|generic`, `host`, `credential_kind` in `agentcore_identity|secrets_manager`, `credential_ref` (an AgentCore Identity provider name or a Secrets Manager secret name, never a value), `repo_allowlist` (non-empty list), `scopes`, `status`, `created_by`). The Postgres backend raises `Unsupported`. `SCMRegistry(secrets, identity: AgentCoreIdentityTokens | None, profile: str)` with `adapter_for(connection: dict) -> SCMAdapter`. A GitHub PAT outside `PROFILE in {dev,testbed}` raises `ConfigError`. `aws/identity.py: AgentCoreIdentityTokens(client, workload_name: str)` with `token_provider(provider_name: str, account_id: str, scopes: list[str]) -> Callable[[], str]` (user id `f"cognito+{account_id}"`, via `GetWorkloadAccessTokenForUserId` then `GetResourceOauth2Token`) and `start_connect(provider_name, account_id, scopes, callback_url) -> str` (authorization URL). The routes are old Task 11's: `POST/GET/DELETE /v1/scm/connections`, `GET /v1/scm/connections/{id}/repos`, `POST /v1/scm/connections/{id}/oauth/start`.

- [ ] **Step 1: Write failing tests** (memory + dynamodb): signed out -> 401; Hatchling 4th repo -> `repo_limit`; tenant B cannot list A's connections (404 on get); the credential value never appears in any response or audit item (fake secret `s3cr3t-value` grep over responses and the audit table); PAT refused under `PROFILE=prod`; `test_identity_token_provider_uses_cognito_user_id` (Stubber); `test_token_never_logged`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_scm_connections.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(scm): connections and registry on storage ports with AgentCore Identity tokens`.

### Task 44: Project modes and generate_tests on ports (replaces old Task 18)

**Files:**
- Modify: `service.py`, `api/app.py`, `store/postgres.py` (mode/generate_tests stored in `projects.params` jsonb)
- Test: `remediation-framework/tests/test_project_modes.py`

**Interfaces:**
- Consumes: `ProjectRepo.update_settings`.
- Produces: old Task 18's interface unchanged: `PUT /v1/projects/{id}/settings {mode, generate_tests}` (scope `projects:write`, admin+, `auto_safe` requires `can('set_mode_auto')`, audited); the default mode is `suggest` and `generate_tests` defaults to `true`; `Service.open_pr` raises `NotApproved("project mode is suggest")` in `suggest`.

- [ ] **Step 1: Write failing tests** (over postgres, memory and dynamodb): old Task 18's five tests, by name.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_project_modes.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(projects): code-creation modes and generate_tests on storage ports`.

---

## Part 3: Compute

### Task 45: Lambda entrypoints for API and webhooks, EMF metrics, packaging

**Files:**
- Create: `remediation/lambdas/__init__.py`, `lambdas/_boot.py`, `lambdas/api.py`, `lambdas/billing_webhook.py`, `lambdas/scm_webhook.py`, `requirements-lambda.txt`, `scripts/build_lambda.sh`
- Modify: `obs.py`, `Makefile` (`lambda-zip`), `.gitignore` (`dist/`)
- Test: `remediation-framework/tests/test_lambdas_http.py`, `remediation-framework/tests/test_emf.py`

**Interfaces:**
- Produces: `_boot.service_from_env(env: Mapping[str, str]) -> tuple[Service, Store]`, cached per container. It reads `ARACHNE_ENV`, `REMEDIATION_STORE=dynamodb`, the bucket names and the secret **names**. `lambdas.api.handler = Mangum(create_app(...), lifespan="off")`. `billing_webhook.handler(event, context) -> dict` and `scm_webhook.handler(event, context) -> dict` decode the raw body (base64 when `isBase64Encoded`) and call the same functions as the FastAPI routes. `obs.emf(name: str, value: float = 1, unit: str = "Count", **dims: str) -> None` prints one EMF JSON line with namespace `Arachne`. It emits `UsageReservations{result}`, `QuotaRefusals`, `BillingWebhook{result}`, `ScmPush{provider,result}`, `UsageLostConsume` and `BusyResponses` where the Prometheus counters fire today (the Prometheus counters stay). `scripts/build_lambda.sh OUT_DIR` produces `OUT_DIR/app.zip` with `pip install --platform manylinux2014_aarch64 --only-binary=:all: --python-version 3.13 -r requirements-lambda.txt -t`.

- [ ] **Step 1: Write failing tests:** API Gateway REST proxy events (fixtures under `tests/recorded/apigw/`) against `lambdas.api.handler` on the memory store: `/auth/me` without a cookie -> 401; `GET /v1/usage` with a session -> 200; `Set-Cookie` preserved. Billing webhook with a base64 body and a valid placeholder signature -> 200, tampered -> 400. `test_emf_line_shape` (`_aws.CloudWatchMetrics[0].Namespace == "Arachne"`, dimensions present). `test_build_script_excludes_tests_and_secrets` (runs the script into a tmp dir and lists the zip: no `tests/`, no `*.pem`, no `.env`).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_lambdas_http.py remediation-framework/tests/test_emf.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement**, and add `mangum` to `requirements.lock`.
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(lambda): API and webhook entrypoints, EMF metrics, Lambda packaging`.

### Task 46: Spike S2: CodeBuild runs DockerSandbox with egress proxy (OWNER-GATED)

**Files:**
- Create: `infra/terraform/spikes/s2-codebuild/{main.tf,variables.tf}`, `infra/codebuild/buildspec-spike.yml`, `docs/spikes/s2-codebuild.md`

- [ ] **Step 1: Write** a throwaway root: one ECR repo, one privileged CodeBuild project (`LINUX_CONTAINER`, `BUILD_GENERAL1_SMALL`, timeout 30), and a role allowed only logs + ECR pull. The buildspec runs the worker image's `DockerSandbox` on one fixture repo and `curl -m 3 http://169.254.170.2/` inside the sandbox, which is expected to fail. Run `terraform init -backend=false && terraform validate` locally.
- [ ] **Step 2: STOP.** Run `terraform plan -out=$SCRATCH/s2.tfplan` only after the owner says yes to planning. Show `terraform show -no-color $SCRATCH/s2.tfplan` to the owner. Do not apply without an explicit "yes".
- [ ] **Step 3: After yes:** apply that plan file, push the image, start one build, and record the outcome, gate results and the curl result in `docs/spikes/s2-codebuild.md`.
- [ ] **Step 4: STOP.** Ask the owner to approve `terraform destroy` (show `terraform plan -destroy` first), then destroy.
- [ ] **Step 5: Commit** `docs(spike): CodeBuild sandbox results` (Terraform state and plan files are not committed).

### Task 47: CodeBuild fix-job runner, dispatcher, job-events handler

**Files:**
- Create: `remediation/jobs/runner.py`, `aws/codebuild.py`, `lambdas/dispatcher.py`, `lambdas/job_events.py`, `infra/codebuild/buildspec-fix-job.yml`, `docker/Dockerfile.codebuild`
- Modify: `cli.py` (`run-job <tenant> <job>`), `egress_proxy.py` (link-local refusal)
- Test: `remediation-framework/tests/test_job_runner.py`, `remediation-framework/tests/test_egress_link_local.py`

**Interfaces:**
- Consumes: `JobQueue.claim_specific`, `heartbeat`, `complete`, `fail`; `Service.execute_job`; `BlobStore`.
- Produces: `run_job(service: Service, store: Store, tenant_id: str, job_id: str, owner: str, heartbeat_s: int = 100) -> str | None`. It returns the outcome, or `None` when the claim is lost. It heartbeats in a thread, and lease loss stops the pipeline. `aws/codebuild.py: start_fix_build(client, project: str, tenant_id: str, job_id: str, attempt: int) -> str` (env vars `TENANT_ID`, `JOB_ID`; `idempotencyToken=f"{job_id}:{attempt}"`). `dispatcher.handler(event, context)` handles stream INSERT/MODIFY to `queued` with `run_after <= now`, respects `ARACHNE_MAX_BUILDS` (a global cap read from config) and leaves the rest queued. `job_events.handler(event, context)` handles CodeBuild `FAILED|STOPPED|TIMED_OUT` -> `fail(...)` only if `lease_owner == build_id`. `egress_proxy.host_allowed` refuses IPv4 `169.254.0.0/16`, IPv6 `fe80::/10` and names that resolve into those ranges, whatever the allowlist says.

- [ ] **Step 1: Write failing tests:** `test_run_job_completes_and_writes_evidence_blob` (memory store, fake pipeline); `test_run_job_lost_claim_returns_none`; `test_heartbeat_loss_aborts`; `test_dispatcher_ignores_non_queued_and_respects_cap`; `test_dispatcher_idempotency_token`; `test_job_events_fails_only_own_lease`; `test_proxy_refuses_link_local_ipv4`; `test_proxy_refuses_link_local_ipv6`; `test_proxy_refuses_name_resolving_to_link_local` (monkeypatched resolver).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_job_runner.py remediation-framework/tests/test_egress_link_local.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** `Dockerfile.codebuild` extends `docker/Dockerfile` with the docker CLI. The buildspec runs `python -m remediation run-job "$TENANT_ID" "$JOB_ID"`, then a sandboxed `curl` to `169.254.170.2` that must fail (a must-pass build step).
- [ ] **Step 4: Run** it (PASS), then the full suite.
- [ ] **Step 5: Commit** `feat(jobs): CodeBuild fix-job runner, dispatcher, job events, link-local egress block`.

### Task 48: Scheduled handlers

**Files:**
- Create: `lambdas/scheduled.py`, `aws/cognito.py`
- Test: `remediation-framework/tests/test_scheduled.py`

**Interfaces:**
- Produces handlers `(event, context) -> dict` (counts), each under its own `SystemScope(purpose)`: `usage_reaper` (`ledger.reap`), `plan_sweep` (`BillingService.sweep`), `queue_sweeper` (queries all 8 `Q#` shards for `run_after <= now` -> `start_fix_build`, then the lease reaper), `advisory_sync` (incremental, stops before `context.get_remaining_time_in_millis() < 60_000`), `advisory_fanout` (advisories stream -> `affected_tenants` -> findings + `NotificationRepo.add`), `audit_anchor` (`anchor_heads`), `audit_verify_all` (emits EMF `AuditVerifyBroken` when non-zero), `queue_reconcile` (EMF `QueueCounterDrift`), and `dcr_cleanup` (calls `aws/cognito.py: delete_unused_clients(client, pool_id, last_seen: Callable[[str], datetime | None], older_than: timedelta = 30 days) -> int`; last-seen comes from items `MCPCLIENT#<client_id>` written by Task 53).

- [ ] **Step 1: Write failing tests** on the memory store with an injected clock, one per handler. `test_usage_reaper_releases_stale`, `test_plan_sweep_reverts_after_grace`, `test_queue_sweeper_redispatches_retry`, `test_advisory_sync_stops_before_timeout`, `test_fanout_creates_findings_for_affected_tenant_only`, `test_audit_anchor_writes_each_chain`, `test_audit_verify_all_emits_metric_on_break`, `test_queue_reconcile_emits_drift`, `test_dcr_cleanup_deletes_only_stale_clients`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_scheduled.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it. Expected: PASS.
- [ ] **Step 5: Commit** `feat(lambda): scheduled reaper, sweeps, sync, fan-out, audit and cleanup handlers`.

### Task 49: AgentCore Runtime LLM client and the fixer/explainer agents

**Files:**
- Create: `aws/agentcore_runtime.py`, `agents/runtime_app.py`, `agents/explainer.py`, `docker/Dockerfile.agent`
- Modify: `bootstrap.py` (`LLM_BACKEND=agentcore`)
- Test: `remediation-framework/tests/test_agentcore_llm.py`, `remediation-framework/tests/test_explainer.py`

**Interfaces:**
- Produces: `AgentCoreRuntimeLLM(client, runtime_arn: str, qualifier: str = "DEFAULT")`, which implements `LLMClient.complete(system, user, max_tokens=2000) -> str` via `invoke_agent_runtime` with payload `{"system","user","max_tokens"}` and a fresh `runtimeSessionId` (33+ chars) per call. `agents/runtime_app.py` is the `bedrock_agentcore` app entrypoint `invoke(payload) -> {"text": str}`, calling Bedrock Converse with model `ARACHNE_MODEL_ID`. The image is `linux/arm64`. `explain(advisory: dict, project: dict | None, llm: LLMClient) -> dict` with keys `summary, impact, fix_guidance, references, explanation`; it only adds content and never drops the advisory's `references`.

- [ ] **Step 1: Write failing tests:** `test_runtime_llm_request_shape` (Stubber); `test_runtime_llm_errors_raise`; `test_fixer_runs_with_runtime_llm_double` (an existing fixer test with the client swapped in); `test_explain_output_keys_and_references_kept` (MockLLM); `test_explain_rejects_non_json_reply`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_agentcore_llm.py remediation-framework/tests/test_explainer.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement**, and pin `bedrock-agentcore` in a separate `requirements-agent.txt` (the agent image only).
- [ ] **Step 4: Run** it. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agents): AgentCore Runtime LLM client, fixer and explainer runtime agents`.

---

## Part 4: MCP server and login

### Task 50: Spike S1: Gateway + Cognito DCR + interceptor with a real MCP client (OWNER-GATED)

**Files:**
- Create: `infra/terraform/spikes/s1-gateway/{main.tf,variables.tf}`, `spikes/s1_echo_target.py`, `docs/spikes/s1-gateway.md`, `remediation-framework/tests/recorded/agentcore/{interceptor_request.json,interceptor_response.json,target_context.json}` (credentials and tokens redacted)

- [ ] **Step 1: Write** a throwaway root: a Cognito pool (Essentials) with resource server `arachne-mcp` and the four scopes; an `aws_bedrockagentcore_gateway` (`authorizer_type = "CUSTOM_JWT"`, `allowed_scopes`, REQUEST+RESPONSE `interceptor_configuration` with `pass_request_headers = true`); one echo Lambda target and an echo interceptor that logs the **event shape with the `authorization` header removed**. Run `terraform init -backend=false && terraform validate` locally.
- [ ] **Step 2: STOP.** After the owner says yes to planning, run `terraform plan -out=$SCRATCH/s1.tfplan` and show `terraform show -no-color` to the owner. Apply only after an explicit "yes".
- [ ] **Step 3: After yes:** enable DCR (Terraform attribute if it exists in the provider, otherwise the owner-approved CLI command shown before running). Connect with the MCP Python SDK and with `claude mcp add --transport http`, and record: whether `aud` is present in access tokens, the protected-resource-metadata discovery behaviour, the interceptor event and `transformedGatewayRequest` shapes, the context key holding the tool name, and the `target___tool` prefix. Save the redacted fixtures.
- [ ] **Step 4: STOP.** Get the owner's yes for destroy (show the destroy plan), then destroy and delete the DCR clients.
- [ ] **Step 5: Commit** `docs(spike): AgentCore Gateway, Cognito DCR and interceptor shapes`.

### Task 51: MCP context signing and read tools target

**Files:**
- Create: `mcp/ctx.py`, `mcp/tools.py`, `mcp/cursor.py`, `mcp/read_target.py`
- Test: `remediation-framework/tests/test_mcp_read_target.py`

**Interfaces:**
- Consumes: Task 50 fixtures; `AdvisoryRepo`, `FindingRepo`, `JobQueue.get`, `RateLimiter`, `explain`, `BlobStore.presign`.
- Produces: `Ctx(account_id: str, scopes: frozenset[str], iat: int, nonce: str, mcp_message_id: str | None)`; `canonical(ctx: dict, tool: str, arguments: dict) -> bytes` (sorted-keys JSON without `_ctx`/`_sig`); `sign_ctx(ctx: dict, tool: str, arguments: dict, key: bytes) -> str` (hex HMAC-SHA256); `verify_ctx(arguments: dict, tool: str, key: bytes, now: int, nonces: NonceStore) -> tuple[Ctx, dict]` (returns ctx + clean args; raises `CtxInvalid`; `iat` within 60 s; nonce unused). `NonceStore.use(nonce: str, ttl_s: int = 300) -> bool` (item `NONCE#<n>`; reads compare expiry). `tool_name_from_context(context) -> str` strips `<target>___` using the key recorded in Task 50. `TOOLS: dict[str, ToolDef(name, scope, input_schema: dict, rate: tuple[int, int | None])]` holds the exact schemas and rate limits of spec 6.2 for `advisories_latest`, `advisories_search`, `repos_affected`, `advisory_explain`, `job_status`, `fix_submit` and `pr_open`. `read_target.handler(event, context) -> dict` returns the tool result JSON, with `{"isError": true, "error": <code>}` for errors. `org_id` defaults to the personal org, and membership is checked on every call.

- [ ] **Step 1: Write failing tests:** `test_target_rejects_missing_sig`; `test_target_rejects_client_supplied_ctx_without_valid_sig`; `test_target_rejects_args_changed_after_signing`; `test_target_rejects_stale_iat`; `test_target_rejects_reused_nonce`; `test_target_fails_closed_without_key`; `test_advisories_latest_cursor_pages`; `test_advisories_search_requires_query_or_package`; `test_repos_affected_scoped_to_membership`; `test_advisory_explain_cached_shared_non_project`; `test_job_status_other_tenant_not_found`; `test_rate_limited_after_60_per_min`; `test_schema_validation_rejects_limit_101`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_mcp_read_target.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `jsonschema` (pin it) for input validation.
- [ ] **Step 4: Run** it. Expected: PASS.
- [ ] **Step 5: Commit** `feat(mcp): signed context verification and read tools Lambda target`.

### Task 52: MCP action tools target (metered)

**Files:**
- Create: `mcp/act_target.py`
- Test: `remediation-framework/tests/test_mcp_act_target.py`

**Interfaces:**
- Consumes: `verify_ctx`, `TOOLS`, `Service.submit`, `Service.open_pr`, `Entitlements.can`, `Ledger.status`.
- Produces: `act_target.handler(event, context) -> dict`. `fix_submit` returns `{job_id, created, usage: {remaining, allowance, resets_at, plan}}`. `pr_open` returns `{url, created, usage}`. A refusal returns `{isError: true, error: "quota_exhausted", resets_at, options: ["upgrade","request_more","wait"]}`. Other refusals use the codes from Global Constraints. The scope check comes first, then the org role (viewer with `fix.submit` -> `not_a_member`/forbidden code as the web API returns).

- [ ] **Step 1: Write failing tests:** `test_fix_submit_reserves_one_use`; `test_pr_open_consumes_exactly_one`; `test_pr_open_twice_consumes_once`; `test_fourth_submit_quota_exhausted_with_options`; `test_suggest_mode_pr_open_not_approved`; `test_viewer_with_scope_refused`; `test_tools_refuse_other_tenant_ids` (B's project_id/job_id -> `not_found`, B's snapshot unchanged); `test_busy_surfaces_as_busy_code`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_mcp_act_target.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it, plus `test_api_mcp_e2e.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(mcp): metered action tools Lambda target`.

### Task 53: Gateway REQUEST/RESPONSE interceptor and scope-mode token validation

**Files:**
- Create: `mcp/interceptor.py`
- Modify: `auth.py` (`TokenValidator` scope mode)
- Test: `remediation-framework/tests/test_mcp_interceptor.py`

**Interfaces:**
- Consumes: Task 50 fixtures, `sign_ctx`, `NonceStore`, `RateLimiter`, `AccountRepo.account_by_identity` (PreAuthScope).
- Produces: `TokenValidator(issuer, audience: str | None, ..., required_scopes_any: frozenset[str] | None = None)`. When `audience is None`, it requires `token_use == "access"`, a `client_id`, and at least one scope from the set. `request_handler(event, context) -> dict` re-verifies the token, resolves `account_id` (the `arachne:account_id` claim, else the identity lookup; unknown -> tool error `not_a_member` with the message "sign in to the web app first"), applies the per-person rate limit, removes client `_ctx`/`_sig`, injects the signed `_ctx`, records `MCPCLIENT#<client_id>` last-seen, and never logs headers. `response_handler(event, context) -> dict` filters `tools/list` by scopes. Both are idempotent under retries.

- [ ] **Step 1: Write failing tests** (with the recorded event shapes): `test_interceptor_strips_client_ctx`; `test_interceptor_signs_verifiable_ctx` (round trip via `verify_ctx`); `test_invalid_token_denied`; `test_scope_mode_rejects_id_token`; `test_tools_list_filtered_by_scope`; `test_interceptor_retry_idempotent`; `test_no_header_values_in_logs` (`caplog` holds no bearer); `test_expired_nonce_item_still_rejects_reuse_within_window`; `test_records_client_last_seen`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_mcp_interceptor.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it, plus `test_sessions_api.py` (TokenValidator unchanged for the audience mode). Expected: PASS.
- [ ] **Step 5: Commit** `feat(mcp): Gateway interceptors with signed caller context and scope filtering`.

### Task 54: Cognito pre-token trigger and upstream identity mapping

**Files:**
- Create: `lambdas/cognito_pre_token.py`, `accounts/cognito_identity.py`
- Modify: `api/auth_routes.py` (identity from Cognito claims)
- Test: `remediation-framework/tests/test_cognito_identity.py`

**Interfaces:**
- Produces: `upstream_identity(claims: dict) -> tuple[str, str]` (provider and subject from the `identities` claim, e.g. `("google", "<google sub>")`; native Cognito users -> `("cognito", sub)`; provider lower-cased). `cognito_pre_token.handler(event, context) -> dict` (V2 event) adds `arachne:account_id` through `claimsAndScopeOverrideDetails.accessTokenGeneration.claimsToAddOrOverride` when the person exists (PreAuthScope lookup), and otherwise leaves the token unchanged. Login providers: Cognito email and Google only.

- [ ] **Step 1: Write failing tests:** `test_google_identity_uses_upstream_sub_not_cognito_sub`; `test_native_user_maps_to_cognito_provider`; `test_pre_token_adds_account_claim_for_known_person`; `test_pre_token_leaves_unknown_person_untouched`; `test_unverified_email_still_refused_at_sign_in`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_cognito_identity.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** it, plus `test_sessions_api.py`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(auth): Cognito upstream identity mapping and pre-token account claim`.

---

## Part 5: Terraform (validate only)

All tasks in this part run only `terraform -chdir=infra/terraform/serverless init -backend=false`, `terraform validate` and `terraform fmt -check -recursive`, plus `.venv/bin/python -m pytest remediation-framework/tests/test_terraform_static.py -q`. None of them makes an AWS call.

### Task 55: Terraform root and data module

**Files:**
- Create: `infra/terraform/serverless/{versions.tf,backend.tf,main.tf,variables.tf,outputs.tf}`, `envs/dev.tfvars`, `envs/prod.tfvars`, `modules/data/{main.tf,variables.tf,outputs.tf}`
- Modify: `.gitignore` (`*.tfplan`, `*.tfstate*`, `.terraform/`, `*.secret.tfvars`), `Makefile` (`tf-validate`)
- Test: `remediation-framework/tests/test_terraform_static.py`

**Interfaces:**
- Consumes: `modules/data/tables.json` (Task 27).
- Produces: in `versions.tf`, `hashicorp/aws` pinned to `~> 6.<N>`, where `<N>` is the first minor whose CHANGELOG adds `interceptor_configuration` to `aws_bedrockagentcore_gateway` (step 1 finds it; 6.67.0 was the latest on 2026-11-11). The provider has `allowed_account_ids = ["471112802887"]` and region `var.region` (default `us-east-1`). `backend.tf` is an S3 backend with partial configuration (bucket/key supplied at init in Task 63, `use_lockfile = true`). Variables: `env`, `region`, `budget_amount` (default 50), `alert_email` (no default, from `TF_VAR_alert_email`), `enable_federation` (default false), and the secret **names**. The data module outputs table names/ARNs, stream ARNs, KMS key ARNs (`data`, `evidence`, `secrets`, `audit`) and bucket names (`evidence`, `media`, `audit-anchor` with Object Lock COMPLIANCE). It also creates an AWS Backup vault, plan (daily, 90-day retention) and a selection covering the `ledger`, `billing` and `audit` tables (spec 8.4).

- [ ] **Step 1: Find** the minimum provider version from the provider CHANGELOG (network read only) and record it in a comment in `versions.tf`.
- [ ] **Step 2: Write failing static tests** (regex over `*.tf`): `test_all_tables_pitr_and_deletion_protection`; `test_tables_match_schema_json`; `test_kms_rotation_on`; `test_buckets_block_public_and_versioned`; `test_no_secret_literals` (no `client_secret\s*=\s*"`, no `password\s*=\s*"`, no `*.secret.tfvars` committed); `test_ttl_only_on_allowed_tables` (main, billing; never ledger, audit); `test_backup_plan_covers_ledger_billing_audit_90d`.
- [ ] **Step 3: Run** `make tf-validate` and the static test. Expected: FAIL.
- [ ] **Step 4: Implement** the root and the data module. Then run `make tf-validate` and the static test. Expected: `Success! The configuration is valid.` and PASS.
- [ ] **Step 5: Commit** `feat(infra): Terraform serverless root and data module`.

### Task 56: Terraform auth module (Cognito)

**Files:**
- Create: `infra/terraform/serverless/modules/auth/{main.tf,variables.tf,outputs.tf}`
- Modify: `main.tf`, `test_terraform_static.py`

**Interfaces:**
- Consumes: the pre-token Lambda ARN (from the compute module output, wired in `main.tf`).
- Produces: a Cognito user pool (Essentials tier, verified email required), a managed-login domain, resource server `arachne-mcp` with scopes `advisories.read`, `repos.read`, `fix.submit` and `pr.open`, the web app client (code flow + PKCE, callback `https://<domain>/auth/callback`), and the pre-token-generation V2 trigger. When `enable_federation = true` it adds a Google IdP whose client secret is read from a `data "aws_secretsmanager_secret_version"` by name (the value enters state only; state is SSE-KMS), with an `email_verified` mapping. DCR is enabled the way Task 50 recorded. Outputs: `user_pool_id`, `issuer`, `discovery_url`, `web_client_id`.

- [ ] **Step 1: Add failing static tests:** `test_no_github_idp` (Appendix C); `test_federation_gated_by_variable`; `test_scopes_exact`; `test_google_secret_from_data_source_only`.
- [ ] **Step 2: Run** the static test (FAIL). **Step 3: Implement.** **Step 4: Run** `make tf-validate` and the static test (PASS).
- [ ] **Step 5: Commit** `feat(infra): Cognito pool, scopes, Google federation gate, pre-token trigger`.

### Task 57: Terraform compute module

**Files:**
- Create: `infra/terraform/serverless/modules/compute/{lambdas.tf,api.tf,roles.tf,schedules.tf,codebuild.tf,ecr.tf,variables.tf,outputs.tf}`
- Modify: `main.tf`, `test_terraform_static.py`

**Interfaces:**
- Consumes: Task 41's policy templates via `templatefile`; the Lambda zip path `var.lambda_zip` (built by `make lambda-zip`); data module outputs.
- Produces: Lambdas (`python3.13`, `arm64`) `api`, `billing-webhook`, `scm-webhook`, `dispatcher`, `job-events`, `mcp-read`, `mcp-act`, `mcp-interceptor`, `cognito-pre-token`, and one per scheduled handler. Reserved concurrency: webhooks 10, each sweep/reaper 1, dispatcher 5. A REST API (regional) with routes per spec 4.2 and the raw body for webhooks. IAM roles: the per-Lambda execution roles; `data` (assume-only with `sts:TagSession`), `preauth` and the system roles from Task 41. EventBridge Scheduler schedules: `usage-reaper rate(10 minutes)`, `plan-sweep rate(15 minutes)`, `queue-sweeper rate(1 minute)`, `advisory-sync rate(1 hour)`, `audit-anchor rate(1 hour)`, `audit-verify rate(1 day)`, `queue-reconcile rate(1 day)`, `dcr-cleanup rate(1 day)`. The CodeBuild project `fix-job` (privileged, timeout 30, ECR image, role limited to its S3 prefix, logs and assuming the data role) and the ECR repos `fix-job` and `agents`. A Lambda event source mapping from the main-table stream to the dispatcher and from the advisories stream to the fan-out handler.

- [ ] **Step 1: Add failing static tests:** `test_every_handler_has_a_function`; `test_reserved_concurrency_values`; `test_schedule_rates_exact`; `test_codebuild_timeout_30_privileged`; `test_mcp_targets_invocable_only_by_gateway_role`; `test_no_wildcard_dynamodb_actions`.
- [ ] **Step 2: Run** the static test (FAIL). **Step 3: Implement.** **Step 4: Run** `make tf-validate` and the static test (PASS).
- [ ] **Step 5: Commit** `feat(infra): Lambdas, REST API, roles, schedules, CodeBuild and ECR`.

### Task 58: Terraform AgentCore module

**Files:**
- Create: `infra/terraform/serverless/modules/agentcore/{gateway.tf,runtime.tf,identity.tf,variables.tf,outputs.tf}`
- Modify: `main.tf`, `test_terraform_static.py`

**Interfaces:**
- Consumes: auth outputs (`discovery_url`), compute outputs (MCP Lambda ARNs), and the image URIs.
- Produces: `aws_bedrockagentcore_gateway` (`authorizer_type = "CUSTOM_JWT"`, `custom_jwt_authorizer { discovery_url, allowed_scopes = [the four] }`, `interceptor_configuration` REQUEST + RESPONSE on `mcp-interceptor` with `input_configuration { pass_request_headers = true }`) and two `aws_bedrockagentcore_gateway_target` named `read` and `act` with the Task 51 tool schemas (generated JSON from `mcp/tools.py`, committed, with a sync test). `aws_bedrockagentcore_agent_runtime` `fixer` and `explainer`, plus a workload identity. When `enable_federation = true`, `aws_bedrockagentcore_oauth2_credential_provider` entries for GitLab, Bitbucket and Azure DevOps, with client secrets taken from Secrets Manager data sources (or a write-only argument if the provider offers one). An explicit Deny on `GetWorkloadAccessTokenForUserId` for every role except `api` and `fix-job`. Output: `gateway_url`.

- [ ] **Step 1: Add failing static tests:** `test_gateway_jwt_scopes_and_interceptors`; `test_tool_schemas_json_in_sync`; `test_identity_deny_for_other_roles`; `test_no_code_interpreter_resource` (Appendix C).
- [ ] **Step 2: Run** the static test (FAIL). **Step 3: Implement.** **Step 4: Run** `make tf-validate` and the static test (PASS).
- [ ] **Step 5: Commit** `feat(infra): AgentCore Gateway, targets, interceptors, runtimes, identity providers`.

### Task 59: Terraform web module (Amplify)

**Files:**
- Create: `infra/terraform/serverless/modules/web/{main.tf,variables.tf,outputs.tf}`
- Modify: `main.tf`, `test_terraform_static.py`

**Interfaces:**
- Produces: an `aws_amplify_app` (manual deploys from a build artifact, with no repo connection) and a branch per env. Rewrites (status `200`) proxy `/api/<*>`, `/auth/<*>`, `/v1/<*>` and `/webhooks/<*>` to the REST API stage URL. A custom-headers CSP with no third-party hosts and `frame-ancestors 'none'`. The media path is reserved as `/media/<*>` -> the media bucket. Output: `app_url`. A variable `use_cloudfront_fallback` (default false) documents spec 5.1's fallback, but nothing is built for it.

- [ ] **Step 1: Add failing static tests:** `test_rewrites_cover_api_auth_v1_webhooks`; `test_csp_no_external_hosts`.
- [ ] **Step 2: Run** the static test (FAIL). **Step 3: Implement.** **Step 4: Run** `make tf-validate` and the static test (PASS).
- [ ] **Step 5: Commit** `feat(infra): Amplify hosting with same-origin rewrites and CSP`.

### Task 60: Terraform ops module: alarms, alert-only budget, anomaly monitor, SES

**Files:**
- Create: `infra/terraform/serverless/modules/ops/{alarms.tf,budget.tf,ses.tf,dashboard.tf,variables.tf}`
- Modify: `main.tf`, `test_terraform_static.py`

**Interfaces:**
- Produces: an SNS topic `arachne-<env>-alerts` with an email subscription to `var.alert_email` (the owner confirms it). Alarms:
  - Lambda `Errors > 0` (5 min) and `Throttles > 0` per function
  - API Gateway `5XXError > 0`
  - DynamoDB `SystemErrors > 0` and `ThrottledRequests > 0` per table
  - CodeBuild `FailedBuilds > 2` per hour
  - EMF `UsageLostConsume > 0`, `QueueCounterDrift > 0`, `AuditVerifyBroken > 0`, `BusyResponses > 20` per 5 min, and Cognito DCR registrations `> 50/day`

  `aws_budgets_budget` (COST, MONTHLY, `var.budget_amount` USD) has notifications ACTUAL 50/80/100% and FORECASTED 100% to `var.alert_email` and **no** `aws_budgets_budget_action`. `aws_ce_anomaly_monitor` + `aws_ce_anomaly_subscription` (IMMEDIATE, SNS). An SES domain identity whose domain is a variable. A CloudWatch dashboard.
- [ ] **Step 1: Add failing static tests:** `test_budget_alert_only_no_actions`; `test_budget_thresholds_exact`; `test_required_alarms_present`; `test_alert_email_not_committed` (no `@` literal in `envs/*.tfvars`).
- [ ] **Step 2: Run** the static test (FAIL). **Step 3: Implement.** **Step 4: Run** `make tf-validate` and the static test (PASS).
- [ ] **Step 5: Commit** `feat(infra): alarms, alert-only budget, anomaly monitor, SES, dashboard`.

### Task 61: Documentation and runbooks

**Files:**
- Modify: `docs/architecture.md`, `docs/security.md`, `docs/deploy.md`, `docs/runbook.md`, `docs/data.md`, `docs/limitations.md`, `docs/roadmap.md`
- Create: `docs/legal/terms.template.md`, `docs/legal/privacy.template.md` (labelled "template for counsel; not legal advice"; carried over from old Task 24)
- Test: `remediation-framework/tests/test_docs_links.py`

- [ ] **Step 1: Write a failing test** `test_docs_links_resolve` (every relative link in `docs/*.md` points to an existing file) and `test_runbook_sections_present` (headings: "Stuck reservation", "Queue counter drift", "Audit chain broken", "Billing webhook replay", "Busy responses spike", "Rotate interceptor HMAC key", "DCR client abuse", "Restore table from PITR", "Owner-gated deploy").
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/test_docs_links.py -q`. Expected: FAIL.
- [ ] **Step 3: Write the docs.** Cover the architecture diagram (spec 4.1), the threat-model additions (interceptor `_ctx`, LeadingKeys, DCR, CodeBuild credential endpoint, Terraform state holding federation secrets), the deploy procedure with every owner gate and the secret names the owner creates (never values), and the honest gaps of spec 10.2 in `limitations.md`.
- [ ] **Step 4: Run** the test. Expected: PASS.
- [ ] **Step 5: Commit** `docs: serverless architecture, security, deploy and runbooks`.

### Task 62: Deployed end-to-end test harness (code only; runs are gated)

**Files:**
- Create: `remediation-framework/tests/deployed/conftest.py`, `tests/deployed/test_scenarios.py`, `tests/deployed/test_iam_isolation.py`
- Modify: `pyproject.toml` (marker `deployed`), `requirements.lock` (`mcp` client SDK, pinned), `aws/cognito.py` (add `create_test_user`, `delete_test_user`)

**Interfaces:**
- Produces: the marker `deployed`. Every test skips unless `ARACHNE_E2E_ENV` is `dev` **and** `ARACHNE_E2E_APPROVED=1`. The fixtures read stack outputs from `terraform output -json` (passed in by path through `ARACHNE_TF_OUTPUTS`). They create Cognito-native test users with `aws/cognito.py: create_test_user(client, pool_id, email) -> tuple[str, str]` (the password is generated and held in memory only) and delete them at teardown. Tests, one per spec 9.2 scenario: `test_signin_and_isolation`, `test_connect_and_scan`, `test_submit_fix_pr_meter`, `test_usage_limit_and_parallel_reserves` (50 parallel -> exactly 3), `test_billing_webhook_replay_order_expiry`, `test_reaper_and_lease`, `test_mcp_real_client` (DCR, `tools/list` filtered, cursor paging, forged `_ctx` rejected, B's ids refused, rate limit), and `test_audit_chains_and_anchor`. `test_iam_isolation.py` covers spec 3.3.4: data role tagged A gets `AccessDeniedException` on GetItem/Query/Put/Tx against B's keys; the pre-auth role is denied on a `T#` key. Teardown follows spec 9.3.

- [ ] **Step 1: Write** the harness and tests.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest remediation-framework/tests/deployed -q`. Expected: all SKIPPED (no env), 0 errors.
- [ ] **Step 3: Run** the full suite. Expected: green (deployed tests skipped).
- [ ] **Step 4: Commit** `test(e2e): deployed-stack scenario and IAM isolation harness (gated)`.

---

## Part 6: Owner-gated AWS tasks

Rules for every task below: run them only with the owner present. Use the default profile and never print, copy or commit credentials. Check `aws sts get-caller-identity --query Account --output text` equals `471112802887` and abort otherwise. Plan files go to the scratchpad, not the repo. `apply` runs only on the exact saved plan file the owner approved.

### Task 63: Preflight and Terraform state bootstrap (OWNER-GATED)

**Files:**
- Create: `infra/terraform/bootstrap/{main.tf,variables.tf}` (S3 state bucket with versioning, SSE-KMS, public access block, and a bucket policy denying non-TLS access), `docs/deploy-log.md`

- [ ] **Step 1: STOP.** Show the owner the read-only preflight commands: `aws sts get-caller-identity --query Account`; `aws service-quotas get-service-quota` for Lambda concurrent executions, CodeBuild concurrent builds and the AgentCore Gateway/Runtime quotas; `aws bedrock list-foundation-models` filtered to `ARACHNE_MODEL_ID`. Run them only after a "yes", and record the values (not credentials) in `docs/deploy-log.md`.
- [ ] **Step 2:** `terraform -chdir=infra/terraform/bootstrap init && terraform plan -out=$SCRATCH/bootstrap.tfplan`, then `terraform show -no-color $SCRATCH/bootstrap.tfplan`.
- [ ] **Step 3: STOP.** Present the full plan output to the owner and wait for an explicit "yes".
- [ ] **Step 4:** `terraform apply $SCRATCH/bootstrap.tfplan`, and record the bucket name in `docs/deploy-log.md`.
- [ ] **Step 5: Commit** `chore(infra): Terraform state bootstrap and preflight record`.

### Task 64: Deploy dev (OWNER-GATED)

- [ ] **Step 1:** Run locally: `make lambda-zip`, `make tf-validate`, and the full test suite (green). Build the `fix-job` and `agents` images locally.
- [ ] **Step 2:** `terraform -chdir=infra/terraform/serverless init -backend-config=bucket=<from Task 63> -backend-config=key=dev/terraform.tfstate`, then `terraform plan -var-file=envs/dev.tfvars -var enable_federation=false -out=$SCRATCH/dev-1.tfplan` and `terraform show -no-color $SCRATCH/dev-1.tfplan`.
- [ ] **Step 3: STOP.** Present the plan (the resource count by type plus the full output) to the owner. Do not proceed without an explicit "yes".
- [ ] **Step 4:** Apply `$SCRATCH/dev-1.tfplan`. Push the images to ECR and seed the plans with `python -m remediation seed-plans --env dev`. Then ask the **owner** to put the secret values (interceptor HMAC key, placeholder billing signing key, GitHub App key, Google and OAuth client secrets) into the secret containers by name. The agent never sees or echoes those values.
- [ ] **Step 5:** Run the plan again with `-var enable_federation=true -out=$SCRATCH/dev-2.tfplan`, then **STOP**, show it, wait for "yes", and apply. Smoke test: `GET /healthz` 200 through Amplify, Gateway `tools/list` 401 without a token. Record the outputs (URLs only) in `docs/deploy-log.md`, then commit `chore(deploy): dev stack deployed`.

### Task 65: Run E1 against dev (OWNER-GATED)

- [ ] **Step 1: STOP.** Show the owner the scenario list, the expected cost note (spec 9.4: under $5 per run; Bedrock tokens are uncapped by a spend limit) and the throwaway GitHub org/test repo to be used. Wait for "yes".
- [ ] **Step 2:** `ARACHNE_E2E_ENV=dev ARACHNE_E2E_APPROVED=1 ARACHNE_TF_OUTPUTS=$SCRATCH/dev-outputs.json .venv/bin/python -m pytest remediation-framework/tests/deployed -m deployed -q`. Expected: all PASS. If Task 27 found DynamoDB Local lacks transactions, also run the ledger race tests here.
- [ ] **Step 3:** Run old Task 23's journeys against the Amplify URL (`E2E_BASE_URL`).
- [ ] **Step 4:** Tear down per spec 9.3 (close test PRs, delete branches and DCR clients). Record the results in `docs/deploy-log.md`.
- [ ] **Step 5: Commit** `test(e2e): dev stack E2E results`.

### Task 66: Deploy prod (OWNER-GATED, separate approval)

- [ ] **Step 1:** Init with `key=prod/terraform.tfstate`, plan with `envs/prod.tfvars`, and run `terraform show -no-color`.
- [ ] **Step 2: STOP.** Present the plan. Prod needs its own explicit "yes"; dev's approval does not carry over.
- [ ] **Step 3:** Apply that plan file. The owner puts the prod secret values. A second gated plan/apply follows with `enable_federation=true`.
- [ ] **Step 4:** Smoke test as in Task 64. SES production access and DNS stay owner actions (listed, not performed).
- [ ] **Step 5: Commit** `chore(deploy): prod stack deployed`.

### Task 67: Retire Postgres adapter, Alembic and old Terraform (OWNER-GATED, Q7)

**Files:**
- Delete: `store/postgres.py`, `db.py`'s Postgres-only paths, `migrations/`, `alembic.ini`, `migrate_cli.py`, `infra/terraform/{main.tf,variables.tf,versions.tf}`, `test_usage_sql.py`, `test_accounts_schema.py`, `test_db_queue.py`, and the `pg_urls`/`db` fixtures
- Modify: `store_contract.py` (drop the postgres param), `docker/docker-compose.yml` (no Postgres), `Makefile`, docs

- [ ] **Step 1: STOP.** Show the owner the deletion list and the evidence that Task 65 passed. Wait for an explicit "yes" (Q7).
- [ ] **Step 2:** Delete and update the files. Every remaining test runs on memory and dynamodb.
- [ ] **Step 3:** Run the full suite plus `make lint sast audit`. Expected: green.
- [ ] **Step 4:** Update `docs/limitations.md` and `docs/roadmap.md`.
- [ ] **Step 5: Commit** `chore: retire Postgres adapter, Alembic migrations and RDS Terraform`.
