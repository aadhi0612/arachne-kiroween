# AWS Serverless (DynamoDB) Platform and Authenticated MCP Server: Design

Status: DRAFT for owner approval. Decision document only; nothing here is built or deployed.
Supersedes, where they conflict: spec `2026-11-10-accounts-billing-scm-ui-design.md` sections 5.1 ("Existing Postgres
RLS tenant isolation is kept"), 5.8 ("Terraform ... validate/plan only") and the Postgres-specific parts of plan
`2026-11-10-accounts-billing-scm-ui.md` (Global Constraints, Tasks 11 and 18 file lists). All product rules of that spec
(one use = one PR, 3 free per person per UTC month, per-person plan, pay/request/wait at the limit, placeholder payment
provider) are unchanged.

Labels used below: **[owner]** = binding owner directive. **[my call]** = my default, owner may overrule.
**VERIFIED** = confirmed in AWS docs during this session (URLs in Appendix A). **UNVERIFIED** = from memory or
inference; must be confirmed in a spike before relying on it.

---

## 0. Owner directives (binding) and what they imply

- **[owner]** Fully serverless, pay-per-request, AWS account 471112802887, IAM user `aadhi_system`, default profile,
  region `us-east-1`. **No spend cap**; an alert-only budget is recommended (section 8.5).
- **[owner]** DynamoDB for everything (chosen over Aurora). Lambda, API Gateway, Bedrock AgentCore (Runtime for agents,
  Gateway as the MCP endpoint, Identity for inbound auth and outbound SCM tokens, optionally Code Interpreter as the gate
  sandbox), Amplify for the UI, Cognito for login, Secrets Manager/KMS, EventBridge schedules, SES, CloudWatch.
- **[owner]** An authenticated-only MCP server so users connect their own LLM client; read tools and action tools;
  action tools metered through the same entitlements/ledger (1 PR = 1 use, 3 free per person per UTC month).
- **[owner]** Realistic media is a separate UI workstream; this spec only reserves hosting for it.

Implications the owner should see up front (each is expanded later, and the top ones are open questions in 10.3):

1. **"DynamoDB for everything" collides with the 400 KB item limit.** `jobs.result` today carries `changed_files`,
   the diff and the evidence bundle; some OSV advisories (kernel-scale) are large. Proposal: S3 holds blobs (evidence
   bundles, diffs, raw OSV JSON, sandbox logs), DynamoDB holds every record and a pointer. Needs owner approval
   (open question Q2).
2. **The gate sandbox cannot be Lambda** (15-minute cap, no Docker) and, on the facts verified, **AgentCore Code
   Interpreter is a poor fit** for multi-ecosystem build/test gates (section 4.3). Proposal: CodeBuild runs fix jobs;
   AgentCore Runtime hosts the LLM agents (fixer, explainer). Open question Q1.
3. **"Pay-per-request" is not fully achievable.** KMS keys ($/key/month), Secrets Manager ($/secret/month), Cognito
   Essentials MAU pricing, CloudWatch alarms, PITR storage, Route 53 zone, optional WAF all have monthly components.
   The current Terraform creates one KMS key and three secrets **per tenant**; that is a per-tenant fixed cost and is
   replaced here by shared keys with encryption context (section 8.4). UNVERIFIED prices; section 9.4 gives ranges.
4. **Cognito cannot federate GitHub directly** (VERIFIED: built-in social IdPs are Google, Facebook, Amazon, Apple, plus
   generic OIDC and SAML; GitHub user login is OAuth 2.0, not OIDC). GitHub sign-in needs a small OIDC shim or is
   dropped from login (GitHub remains an SCM connection). Open question Q4.

---

## 1. DynamoDB data model

### 1.1 Tables

Five tables, all on-demand capacity, PITR on, deletion protection on, SSE-KMS with a customer-managed key per data
class. Several tables (not one) because IAM, streams, backup and retention differ by class; transactions can span
tables in one account and region (VERIFIED).

| Table | Holds | Stream | Writers (IAM role) |
|---|---|---|---|
| `arachne-<env>-main` | tenants, accounts, identities, memberships, invitations, sessions, projects, SCM connections, findings, dependency inventory, jobs, job events, approvals, webhook deliveries, idempotency and uniqueness sentinels, sync runs, rate-limit buckets | yes (NEW_AND_OLD_IMAGES): job dispatch | app-scoped, pre-auth, system, worker |
| `arachne-<env>-ledger` | usage counters, reservations, append-only usage events, usage requests, pending-request sentinels | no | ledger (system and scoped) |
| `arachne-<env>-billing` | plans, account plans, billing customers, subscriptions, invoice mirror, webhook inbox, usage reports | no | billing-system |
| `arachne-<env>-audit` | per-chain head items and entries | yes: S3 Object Lock anchor | audit-append only |
| `arachne-<env>-advisories` | advisories per package, alias index, change feed, KEV/EPSS joins | yes: affected-repo fan-out | sync only (global, not tenant data) |

All tables: generic key names `PK`, `SK`. GSIs are per table, as section 1.2 uses them (and as
`remediation/store/schema.py` `TABLES` defines them): `main` has `GSI1` (tenant listing, dependency fan-out, job
queue), `GSI2` (findings by severity, jobs by tenant) and `GSI3` (running-lease index); `ledger` has `GSI1` (reaper,
request lists); `billing` has `GSI1` (subscription expiry); `advisories` has `GSI1` (change feed); `audit` has none.
Each `GSIn` is keyed on `GSInPK`/`GSInSK`, ProjectionType ALL, and sparse (an item is indexed only when it has the
attribute). No LSIs (avoids the 10 GB item-collection limit; UNVERIFIED that the limit applies only with
LSIs, so LSIs are simply not used).

Key prefixes: `T#<tenant_id>` (tenant-led), `A#<account_id>` (person-led), `U#E#<email_key>` / `U#I#<identity_key>`
(allowance-key-led), global sentinels (`EMAIL#`, `IDENT#`, `SESS#`, `INVTOK#`, `BEV#`, `INV#`, `UREP#`). Tenant- and
person-led prefixes are what the IAM `dynamodb:LeadingKeys` condition binds to (section 3.2).

### 1.2 Item layouts

`main` table (abridged; every item also carries `type`, `created_at`, `v` (version, number) where noted):

| Entity | PK | SK | GSI | Notes |
|---|---|---|---|---|
| Tenant meta | `T#t` | `META` | GSI1 `TENANTS` / `t` (system listing) | `name` (per-owner label, not unique), `max_concurrency`, `owner_count`, `running` (concurrency counter), `v` |
| Membership (tenant side) | `T#t` | `MEM#a` | | `role`; written in the same transaction as the person side |
| Membership (person side) | `A#a` | `MEM#t` | | `role` duplicated; both sides change together |
| Account profile | `A#a` | `PROFILE` | GSI1 `ACCTDEL` / `a` only while a deletion's cleanup is pending (system sweep) | `email`, `email_exact`, `email_norm`, `display_name`, `personal_tenant_id`, `deleted_at`, `v` (bumped by every change that adds person-side identities or memberships, see 1.3) |
| Identity (person side) | `A#a` | `IDENT#<provider>#<subject>` | | lets `keys_for` pick the first identity by SK order |
| Email sentinel | `EMAIL#<email_exact>` | `EMAIL` | | `account_id`; exists only while the account is live (replaces partial unique index `accounts_email_exact_live`) |
| Identity sentinel | `IDENT#<provider>#<subject>` | `IDENT` | | `account_id` (replaces `identities` PK) |
| Tombstone | `TOMB#<key_hash>` | `P#<yyyy-mm>` | | TTL = start of month after next; lookup also checks period |
| Invitation | `T#t` | `INVITE#<id>` | | `email_exact`, `role`, `expires_at`, `accepted_at` |
| Invite token sentinel | `INVTOK#<sha256>` | `INVTOK` | | `tenant_id`, `invite_id`, `email_exact`, `role`, `expires_at`, `accepted_at`; TTL expires+30d |
| Session | `SESS#<sha256(cookie)>` | `SESS` | | `account_id`, `csrf_token`, `created_at`, `expires_at`, `revoked_at`; TTL expires+1d (kept after revoke until then) |
| Session (person side) | `A#a` | `SESS#<hash>` | | `expires_at`; TTL as above; removed on revoke; `revoke_all` and the deletion cleanup remove both items |
| Project | `T#t` | `PROJ#p` | | `repo`, `name`, `scm_provider`, `connection_id`, `mode`, `generate_tests`, `params` |
| Repo uniqueness | `T#t` | `REPO#<repo>` | | `project_id` (replaces `UNIQUE (tenant_id, repo)`) |
| SCM connection | `T#t` | `CONN#c` | | provider, host, `credential_provider` (AgentCore Identity name) or `secret_name`, allowlist, `created_by` |
| Finding | `T#t` | `FIND#p#<pkg>#<ver>#<advisory>` | GSI2 `T#t#FIND` / `<severity>#<first_seen>` | upsert updates `kev`, `epss` only (as today) |
| Dependency inventory | `T#t` | `DEP#p#<eco>#<name>` | GSI1 `DEP#<eco>#<name>` / `T#t#p` | **cross-tenant GSI, system role only** (advisory fan-out) |
| Job | `T#t` | `JOB#j` | GSI1 `Q#<shard>` / `<run_after>#j` while queued; GSI2 `T#t#JOBS` / `<created_at>#j` | `status`, `outcome`, `attempts`, `max_attempts`, `run_after`, `lease_owner`, `lease_until`, `account_id`, `email_key`, `identity_key`, `params`, `result_ref` (S3), `result_summary`, `project_name` (denormalised for `list`) |
| Running-lease index | (job item) | | GSI3 `LEASE#<shard>` / `<lease_until>#j`, present only while running | used by the lease reaper and `live_ids` |
| Job idempotency | `T#t` | `IDEMP#<key>` | | `job_id` (replaces `UNIQUE (tenant_id, idempotency_key)`) |
| Job event | `T#t#JOB#j` | `EV#<ts>#<seq>` | | `stage`, `message[:1000]`; TTL 180d [my call] |
| Approval | `T#t` | `APPR#j#<kind>` | | `status`, `requested_by`, `decided_by`, `decided_at`, `note` |
| Webhook delivery | `T#t` | `WHD#<delivery_id>` | | TTL 30d |
| Sync run | `SYNC#<source>` | `<finished_at>#<id>` | | system only |
| Rate-limit bucket | `A#a` | `RL#<bucket>` | | token bucket as GCRA `tat` (epoch microseconds): `SET` when idle, conditional `ADD` otherwise; TTL 1h after the last take |
| Rate-limit day counter | `A#a` | `RL#<bucket>#D#<yyyy-mm-dd>` | | `n`, conditional `ADD` (`n < per_day`); TTL 1h after that UTC day |

`ledger` table:

| Entity | PK | SK | Notes |
|---|---|---|---|
| Email-key counter | `U#E#<ek>` | `P#<yyyy-mm>` | `consumed`, `reserved`, `granted`, `v` |
| Identity-key counter | `U#I#<ik>` | `P#<yyyy-mm>` | same fields |
| Pair counter | `U#P#<ek>#<ik>` | `P#<yyyy-mm>` | same fields (needed for exact union, section 2.1) |
| Reservation | `U#E#<ek>` | `R#<job_id>` | `state` RESERVED/CONSUMED/RELEASED, `period`, `ik`, `account_id`, `overage`, `awaiting_approval`, `reap_after`, `reason`; GSI1 `REAP#<shard>` / `<reap_after>#<job>` only while RESERVED |
| Usage event (append-only) | `U#E#<ek>` | `EV#<ts>#<kind>#<job or request>` | history and audit of the ledger; never updated |
| Usage request | `U#E#<ek>` | `REQ#<id>` | `status`, `message`, `account_id`, `ik`; GSI1 `REQS#<status>` / `<created_at>` (admin list) |
| Pending-request sentinels | `U#E#<ek>` and `U#I#<ik>` | `REQPENDING` | at most one pending request per person (either key) |

`billing` table:

| Entity | PK | SK | Notes |
|---|---|---|---|
| Plan | `PLAN#<code>` | `PLAN` | seeded at deploy; `included_uses`, `repo_limit`, `seat_limit`, `overage_mode`, `features`, `price_note` |
| Account plan | `A#a` | `PLAN` | `plan_code`, `since`, `v` (absent = Hatchling) |
| Billing customer | `A#a` | `CUSTOMER` | `provider`, `provider_customer_id` |
| Subscription | `A#a` | `SUB` | `plan_code`, `status`, `current_period_end`, `grace_until`, `order_key` = `<event_ts fixed-width UTC>#<event_id>`, `v`; GSI1 `EXP#<shard>` / `<expires_at>` while past_due or canceled |
| Invoice mirror | `A#a` | `INVOICE#<provider_invoice_id>` | plus sentinel `INV#<provider_invoice_id>` holding `account_id` (replaces `UNIQUE (provider_invoice_id)` and the "same account" update guard) |
| Webhook inbox | `BEV#<provider>#<event_id>` | `BEV` | `payload`, `received_at`, `processed_at`; TTL 400d after processed [my call] |
| Usage report | `UREP#<idempotency_key>` | `UREP` | placeholder provider only |

`audit` table:

| Entity | PK | SK | Notes |
|---|---|---|---|
| Chain head | `CH#<chain>` | `HEAD` | `seq`, `hash` |
| Entry | `CH#<chain>` | `E#<seq zero-padded 12>` | `actor`, `action`, `resource`, `detail`, `prev_hash`, `hash`, `ts`, `tenant_id` |
| Chain registry | `CHAINS` | `CH#<chain>` | `chain`; written only in the transaction of a chain's first entry, never updated; `chains()` queries this partition to enumerate chains (the audit table has no scan or GSI). The audit-append IAM role (Task 41) needs `PutItem` on `PK = CHAINS` as well as `CH#*` |

Chains: `T#<tenant_id>` for tenant events; `A#<account_id>` for person events that today have `tenant_id NULL`
(billing, account deletion, MCP calls without a tenant); `SYS` for truly global events (sync runs). Today's chain is
one global chain serialised by `pg_advisory_xact_lock(727001)`; per-chain heads remove the global hotspot and make
`audit_verify` per chain (section 2.7).

`advisories` table (global, read by every tenant, written only by sync):

| Entity | PK | SK | Notes |
|---|---|---|---|
| Advisory per package | `PKG#<eco>#<name>` | `ADV#<id>` | OSV `affected` ranges for this package, summary, severity, source, licence, `raw_ref` (S3) when the full record exceeds ~300 KB |
| Advisory head | `ADV#<id>` | `META` | aliases, summary, details (truncated), modified, kev, epss, packages list |
| Alias | `ALIAS#<CVE/GHSA id>` | `ADV#<id>` | |
| Feed | (on advisory head) GSI1 `FEED#<ingest day>#<shard 0..7>` / `<ingest_ts>#<id>` | | cursor = opaque base64 of (day, per-shard last SK) |
| KEV / EPSS | `CVE#<id>` | `ENRICH` | `kev`, `epss` |

### 1.3 Access patterns mapped from the existing code

Every `c.execute(...)` / SQL function in the code read for this spec, mapped. "Tx" = `TransactWriteItems`.
Full table in Appendix B; the patterns that change semantics or are easy to drop:

- `Ledger.keys_for`: GetItem `A#a/PROFILE` (strongly consistent) + Query `A#a` `begins_with(SK,'IDENT#')` Limit 1.
  SK order is **byte order**; Postgres `ORDER BY provider, subject` used the database collation. With lower-case
  ASCII provider names and numeric/opaque subjects this is the same order; a unit test pins it.
- `account_by_email` matches `lower(btrim(email))` (exact form), never `email_norm`: GetItem `EMAIL#<email_exact>`.
- `create_account_with_personal_org`: one Tx (profile, email sentinel `attribute_not_exists`, identity sentinel,
  identity item, tenant meta `owner_count=1`, both membership items).
- `_link` vs `delete_account` race (Postgres `FOR SHARE` vs `FOR UPDATE`): the link Tx **updates** the profile
  (`v += 1`, condition `attribute_exists(PK) AND attribute_not_exists(deleted_at)`), and so do `create_org` and
  `accept_invite`; the deletion core conditions on the `v` it read. A ConditionCheck alone is not enough: it does not
  change the item, so a link committed between the deletion's read and its Tx would leave an `IDENT#` sentinel
  pointing at a deleted account. With the bump, the loser re-resolves exactly as today. Every future writer of
  person-side identity items must bump `v` the same way. Session writes (`A#a/SESS#h`) and rate-limit buckets do
  **not** bump `v`: session `create` has a ConditionCheck on the live profile, the deletion cleanup re-reads the
  partition after the core commits, and lookup re-checks the profile, so a session can never outlive its account.
- `delete_account` is two-phase (no ceiling on memberships or sessions): (1) an atomic **core** Tx: profile scrub +
  soft-delete (condition `v = :read`), email sentinel, identity sentinels and identity items, tombstones, and the
  GSI1 marker `ACCTDEL` on the profile; bounded by the identity count (3 items each; over 32 identities it fails
  closed with nothing written). (2) an idempotent **cleanup**, re-read from `A#a` after the core committed, in Txs of
  at most 100 actions: per membership both sides plus tenant meta `v += 1` (`owner_count -= 1` for an owner) as one
  unit whose person-side delete is conditioned `attribute_exists` (the done-marker: a unit never applies twice), per
  session both items. Nothing can be added behind it (every person-side writer requires a live profile). The marker
  is removed when the cleanup is done, after the `account.deleted` / `org.frozen` audits (at-least-once); a crash in between leaves no dangling sentinel or identity, and the cleanup
  is resumed by `delete_account` (which still answers "account not found") or the system sweep `finish_deletions`
  (Query GSI1 `ACCTDEL`). Until then the dead person's memberships exist: `set_role` counts only live owners and
  adds ConditionChecks that the target's and a remaining owner's profiles are still live; `is_frozen`/invite/accept see the old
  `owner_count` until the cleanup runs (documented window).
- `accept_invitation`: Tx = update `INVTOK#h` set `accepted_at` with condition `attribute_not_exists(accepted_at) AND
  expires_at > :now AND email_exact = :caller_exact`; ConditionCheck tenant meta `owner_count > :0` (frozen org refuses
  **without burning the token**: the whole Tx cancels); Put both membership items with `attribute_not_exists` **unless**
  a pre-read shows the membership exists (then no Put: never demotes, token still consumed, same as `ON CONFLICT DO
  NOTHING`).
- `set_role`: Query `T#t begins_with MEM#`, then Tx updating both membership items and tenant meta `owner_count`
  (condition `owner_count > :1` when demoting the last owner; `v` check for concurrent role edits).
- `purge_identity_tombstones` (only months before the current one): replaced by TTL set to the first day of the month
  after next; reads also compare the period, so a not-yet-deleted stale tombstone never matches (TTL deletion is
  lazy; UNVERIFIED exact delay, typically within days).
- `session_lookup` / `session_revoke`: GetItem `SESS#h` + GetItem profile (live check); revoke = Tx (Update `SESS#h`
  condition `attribute_not_exists(revoked_at)`, Delete `A#a/SESS#h`); reads compare `expires_at` (never trust TTL to
  have deleted). Session create = Tx (ConditionCheck profile live, Put both items `attribute_not_exists`).
  `revoke_all(account_id)` (new) = Query `A#a begins_with SESS#`, delete both items per session (the same removal the
  deletion cleanup uses); returns the sessions that were still usable.
- `claim_job` (per-tenant `max_concurrency`), `heartbeat`, `complete`, `fail` (backoff, `run_after`, dead-letter),
  `reap_expired_jobs`, `live_job_ids`: section 2.2.
- `webhook_deliveries` dedupe: Put `T#t/WHD#id` `attribute_not_exists`.
- `sync_runs` / `data_status`: Query `SYNC#<source>` ScanIndexForward=false with filter on status, Limit small.
- `list_tenants`: Query GSI1 `TENANTS` (system role).
- `usage_consume` returning false after a reap (feeds `USAGE_LOST_CONSUME`): consume Tx cancels on
  `state = RESERVED`; the adapter reads the reservation; `RELEASED` -> return False (metric + log), `CONSUMED` -> True.
- `usage_assert_not_future` and `usage_assert_scope/system`: kept as Python guards inside the ledger module (the SQL
  definer functions disappear; the guard moves with them).
- `is_overage`: GetItem reservation, read `overage` where `state = CONSUMED`.
- `seat_emails` + invitations count, `_count_owned`, `_owned_tenants`: Query `A#a begins_with MEM#` filter
  `role=owner`; per owned tenant Query `T#t begins_with MEM#`, `begins_with INVITE#`, `begins_with PROJ#`
  (`Select=COUNT`). Same N+1 shape as today; tenant counts are small.
- `billing_expire`: GSI1 `EXP#<shard>` range `<= now`, section 2.4.

### 1.4 Item size and hot-partition notes

- **Item size (400 KB, UNVERIFIED as a number here but long-standing):** job `result` moves to S3
  (`s3://arachne-<env>-evidence/<tenant>/<job>.json`, SSE-KMS, encryption context `tenant_id`); the job item keeps
  `result_ref`, `outcome`, gates summary, versions. Findings and job events are separate items. Advisory per-package
  items hold only that package's ranges; oversize raw OSV goes to S3. Transactions are capped at 100 items and 4 MB
  (VERIFIED); the largest planned Tx (enqueue+reserve) is ~11 items.
- **Transactional writes cost two write units per item** (two-phase commit, VERIFIED in AWS blog on transactions);
  cost section accounts for it.
- **Hot partitions:** sentinels and counters are hash-distributed. Known hot spots and mitigations:
  queue GSI (`Q#<shard>`, 8 shards [my call]), reaper GSIs (`REAP#<shard>`, `EXP#<shard>`, `LEASE#<shard>`), advisory
  feed (`FEED#<day>#<shard>`; the initial bulk OSV import uses the OSV `modified` day as the feed day so it spreads
  over history instead of landing in one day partition). A GSI that throttles back-pressures base-table writes
  (UNVERIFIED wording; long-standing behaviour), so the sync writer rate-limits itself.
- **Audit heads** are single items: optimistic append tops out around tens of appends per second per chain before
  retries dominate (UNVERIFIED, to measure). MCP call audits go to the person chain `A#a`, not the tenant chain, to
  spread load.
- **Stream ordering:** stream records of one transaction can appear at different times and interleave with other
  transactions (VERIFIED); stream consumers (dispatcher, audit anchor, fan-out) are idempotent and re-read items.
- Transactions cannot use indexes (VERIFIED): every conditional write targets base-table keys; GSIs are only for
  discovery, followed by a conditional base-table write.

---

## 2. Reproducing each Postgres guarantee

### 2.1 Usage ledger atomicity

Postgres today: per-person advisory lock on both allowance keys, tally = events whose `email_key = ek OR identity_key =
ik` in the period, reserve only if `consumed + live_reserved < plan_uses + granted` (else metered overage if allowed),
one reserve row and one terminal row per job (partial unique indexes), period fixed at reserve, reaper with two ages.

DynamoDB design (exact, not approximate):

- **Union counting.** The OR-tally equals `C(ek) + C(ik) - C(ek AND ik)` (inclusion-exclusion). Every reservation,
  consume, release and grant updates three counter items for its own keys and period: `U#E#ek`, `U#I#ik`, `U#P#ek#ik`.
  For a caller `(ek, ik)`: `used = (cons+res)(E) + (cons+res)(I) - (cons+res)(P)`, `granted` likewise.
  The three items are distinct, so one Tx may touch all three (no two actions on one item, VERIFIED).
- **Serialisation without a lock (optimistic concurrency).** Reserve: strongly consistent `TransactGetItems` of the three
  counters, the account-plan item and (if needed) the subscription; compute; then one Tx:
  1. Put reservation `U#E#ek/R#job` with `attribute_not_exists(PK)` (one reserve per job);
  2. Update each counter `reserved += 1` with condition `v = :read_v` (or `attribute_not_exists(v)` for a new period)
     and `v = v + 1`;
  3. ConditionCheck account plan `v = :read_v` (allowance depends on plan); on the overage path also ConditionCheck the
     subscription `status IN (active, trialing) AND plan_code = :plan` (reproduces `usage_overage_allowed`);
  4. Put the append-only usage event.
  Any concurrent change to any of those items cancels the Tx; the adapter re-reads and retries with jitter (budget 25
  attempts [my call]). This is equivalent to holding the Postgres lock on both keys: two people sharing a key touch the
  same counter item and are serialised too. On budget exhaustion the API returns a retryable `busy` (HTTP 503 +
  `Retry-After`), never `quota_exhausted` by mistake and never a fourth use.
- **Idempotent retry of reserve:** if the reservation exists and is `RESERVED` for the same account -> `ok`; otherwise
  `JobAlreadySettled` (today's `job already reserved`). Because the reservation PK includes `ek`, a different person
  reserving the same job id would not collide on the item; job ids are server-generated UUIDv4 and the job item stores
  `ek`, so consume/release always address the right item. Accepted gap, documented.
- **Period fixed at reserve:** stored on the reservation; consume/release/reap update the counters of that stored period
  (month-boundary test: reserve 23:59:59 on the 31st, consume after midnight -> counted in the reserve month).
- **Consume:** Tx = update reservation `state RESERVED -> CONSUMED` (condition `state = RESERVED`), counters
  `reserved -1, consumed +1` (no version condition needed: the reservation condition already serialises the job, and
  counters only need atomic arithmetic; `v` is still incremented so concurrent reserves re-read), usage event.
  Returns per 1.3. Overage reporting reads `overage` from the reservation (as `is_overage`).
- **Release:** same shape, `RESERVED -> RELEASED`, `reserved -1`; no-op when no reservation or already terminal.
- **mark_awaiting:** update reservation `awaiting_approval = true`, `reap_after = created_at + hold_age`, condition
  `state = RESERVED`.
- **Transfer (major-bump re-run, called by `decide`):** if old is `RESERVED` and old period == current period: one Tx
  (old -> RELEASED reason `superseded`, Put new reservation, counters: `v` bump only, net zero). If the periods differ
  (approved next month) or the old one was already released: one Tx releasing old on its period's counters (if still
  reserved) and reserving new on the current period's counters with the full quota check; on `quota_exhausted` the
  whole Tx is not attempted and the old stays reserved (today's rollback behaviour).
- **Idempotency tokens:** `ClientRequestToken` is valid for 10 minutes and a reused token with changed parameters raises
  `IdempotentParameterMismatch` (VERIFIED). So the token is `uuid5(job_id, op, attempt_no)`: it protects SDK network
  retries of one attempt only; logical idempotency comes from the item-state conditions above.
- **Reaper (system role, EventBridge Scheduler every 10 min):** Query `REAP#<shard>` with `reap_after <= now` (age is
  `max_age` 40 min normally, `hold_age` 7 days when awaiting approval, as today). For each: Tx releasing it (reason
  `reaped`) with a ConditionCheck on the job item: `NOT (status = queued) AND NOT (status = running AND lease_until >
  :now)`. This replaces `p_keep = live_job_ids()` and is race-free per job. A consume racing the reaper: one of the two
  Tx wins on `state = RESERVED`.
- **Grants:** Tx = update request `status pending -> granted` (condition), counters `granted += qty` for the request's
  keys and the current period, usage event, delete both `REQPENDING` sentinels. `request_more` = Tx putting the request
  and both sentinels with `attribute_not_exists` (replaces "at most one pending per person").
- **Enqueue + reserve in one Tx** (an improvement over today's reserve-then-enqueue-then-release-on-failure): idempotency
  sentinel, job item, reservation, three counters, plan check, tenant meta ConditionCheck (not frozen), usage event.

### 2.2 Job queue: claim, lease, heartbeat (no SKIP LOCKED)

- **Enqueue:** above; queued jobs carry sparse `GSI1PK = Q#<hash(job) mod 8>`, `GSI1SK = <run_after>#<job>`.
- **Dispatch:** the `main` stream (INSERT of a job, or MODIFY back to `queued`) triggers the dispatcher Lambda; a
  sweeper (every 1 min, the EventBridge Scheduler minimum, UNVERIFIED) queries all 8 queue shards for `run_after <= now`
  to pick up retries and missed events.
- **Claim:** one Tx: update job `status queued -> running`, `attempts += 1`, `lease_owner = <build id or worker id>`,
  `lease_until = now + 300 s`, remove `GSI1*`, set `GSI3*` (lease index), condition `status = queued AND run_after <=
  :now`; update tenant meta `running += 1` with condition `running < max_concurrency` (replaces the serialised
  per-tenant count in `claim_job`). Losing claimers get `TransactionCanceled` and move on.
- **Heartbeat:** UpdateItem `lease_until = now + 300` with condition `lease_owner = :me AND status = running`; a false
  return means the lease was lost (same contract as today). The job runner heartbeats every 100 s.
- **Complete:** Tx: job `running -> done` with `lease_owner = :me`, tenant `running -= 1`.
- **Fail:** Tx: if `attempts >= max_attempts` -> `dead`, else `queued` with `run_after = now + backoff(attempts)`
  (same `backoff()`), tenant `running -= 1`; then usage release on `dead` as today.
- **Lease reaper (sweeper):** Query `LEASE#<shard>` `lease_until < now`; Tx per job back to `queued`/`dead` with
  condition `lease_until < :now AND status = running`, tenant `running -= 1`, error suffix `[lease expired]`.
- **live_ids:** not needed any more (2.1 reaper checks the job item directly); kept on the port for the in-memory fake.
- Every transition out of `running` decrements `running` in the same Tx, so the counter cannot drift except by a bug;
  a daily reconcile job recomputes it from `LEASE#` items and alarms on mismatch.

### 2.3 Billing webhook inbox: idempotency and ordering

- **Record (two steps):** Put `BEV#provider#event_id` with `attribute_not_exists(PK)`. On condition failure, GetItem
  and process only if `processed_at` is absent (today's "recorded but never processed" retry rule); otherwise it is a
  duplicate delivery and nothing happens.
- **Apply:** one Tx: update subscription with condition `attribute_not_exists(order_key) OR order_key < :new_key`,
  where `order_key = <provider event time as fixed-width UTC, microseconds>#<event_id>`; update account plan to the
  effective plan; update inbox `processed_at` with `attribute_not_exists(processed_at)`. If the subscription condition
  fails (stale or duplicate), a second small Tx marks the event processed and the audit says `stale`/`duplicate` (today's
  behaviour). Comparison is **byte order** on one string; Postgres compared `(timestamptz, text)` with text collation.
  Event ids are ASCII from the provider; a unit test pins equal-timestamp ordering.
- The per-person advisory lock (`billing_subscription_lock`) is replaced by the `order_key` condition plus the plan
  item `v` condition; reading `cur` (for grace carry-over) is a strongly consistent GetItem before the Tx, and the Tx
  includes `v = :read_v` on the subscription so a concurrent event forces a re-read.

### 2.4 Subscription expiry race

`billing_expire` today locks each person and re-checks in a fresh statement so a committed reactivation wins. Here:
the plan-expiry sweep (EventBridge Scheduler, every 15 min [my call]) queries GSI1 `EXP#<shard>` `expires_at <= now`;
per account one Tx: update account plan to `hatchling` with condition `plan_code <> hatchling`, and ConditionCheck on
the subscription `order_key = :read_key AND status IN (past_due, canceled) AND expiry <= :now`. A reactivation that
committed in between changed `order_key` -> the sweep Tx cancels -> skipped (reactivation wins). A webhook racing the
sweep is serialised by DynamoDB's transaction conflict handling.

### 2.5 Seat and repo limits

Today these are check-then-act (count, then insert, no lock): a race can exceed a limit by one. The DynamoDB design
keeps the counting queries and adds a per-person serialisation point: connecting a repo or inviting a member includes a
ConditionCheck/Update on `A#<actor>/LIMITS` (`v` bump) in the same Tx as the project/invitation Put. Concurrent connects
by the same person serialise; two different owners of one multi-owner organisation racing can still exceed by one
(same as today; documented, low value to close).

### 2.6 Uniqueness via sentinel items

| Postgres constraint | Sentinel |
|---|---|
| `accounts_email_exact_live` (partial unique) | `EMAIL#<email_exact>`, deleted in the account-deletion Tx |
| `identities` PK `(provider, subject)` | `IDENT#<provider>#<subject>` |
| `invitations.token_hash` unique | `INVTOK#<hash>` |
| `projects UNIQUE (tenant_id, repo)` | `T#t/REPO#<repo>` |
| `jobs UNIQUE (tenant_id, idempotency_key)` | `T#t/IDEMP#<key>` |
| `approvals UNIQUE (job_id, kind)` | the approval item key itself |
| `usage_events_one_reserve` / `_one_terminal` | reservation item + `state` condition |
| `billing_events (provider, event_id)` | `BEV#...` |
| `invoices.provider_invoice_id` | `INV#<id>` |
| `billing_usage_reports.idempotency_key` | `UREP#<key>` |
| `webhook_deliveries (tenant, delivery)` | `T#t/WHD#<id>` |
| sessions `id_hash` | `SESS#<hash>` |

**Organisation names:** the task brief asked for an org-name sentinel, but migration 0003 deliberately **dropped**
`tenants_name_key`: names are per-owner display labels "not a global namespace (no squatting, no cross-customer
oracle)". I keep them non-unique. If the owner wants uniqueness per owner, it is `A#<owner>/ORGNAME#<lower(name)>`.
Open question Q6.

### 2.7 Hash-chained audit

- Append (one Tx, optimistic): read head `CH#<chain>/HEAD` (`seq`, `hash`); compute the entry hash (below); Tx =
  update head with condition `seq = :read_seq` + Put entry `E#<seq+1>` with `attribute_not_exists` (+ Put the
  registry item `CHAINS/CH#<chain>` on a chain's first entry). Retry on conflict.
- Entry hash (`audit_hash`, version `arachne-audit-v2`): `hash = hex(sha256(F(v) || F(chain) || F(seq) || F(prev) ||
  F(tenant) || F(actor) || F(action) || F(resource) || F(canonical_json(detail)) || F(ts)))`, where
  - `v` is the literal `arachne-audit-v2`; `chain` is the chain name (`T#t`, `A#a`, `SYS`); `seq` is the entry's
    position (the `E#` key) in ASCII decimal without padding; `prev` is the previous entry's hex hash (64 `0`s for
    seq 1); `ts` is the entry's ISO timestamp string;
  - `F(s)` for a string is the netstring `<byte length of UTF-8(s) in ASCII decimal>:<UTF-8(s)>,` and `F(None)` (an
    absent `tenant` or `resource`) is the single byte `~`, so `None` and `""` (`0:,`) differ;
  - `canonical_json` is `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, with integral
    `Decimal`s as ints and others as their exact string (there is no `jsonb::text` normalisation any more).
  The encoding is prefix-free, so no movement of characters across field boundaries keeps the hash, and an entry
  moved to another position or chain no longer verifies. Unlike v1 (plain concatenation, as in the Postgres
  `audit_append`), the item chain no longer shares the Postgres construction; the Postgres global chain is unchanged.
- Immutability: the audit-append role has `PutItem`/`UpdateItem` on head and entry keys and `PutItem` on the
  `CHAINS` registry partition only, no `DeleteItem`; the
  entry Put is conditional so it can never overwrite. A DynamoDB admin could still rewrite a chain, so the audit table
  stream feeds an anchor Lambda that writes each chain's head hash to the existing S3 Object Lock (COMPLIANCE) bucket
  hourly; `audit_verify(chain)` checks the chain and the latest anchor.
- `audit_verify` becomes per chain (returns first broken `seq` or 0); a system job verifies all chains nightly.
- As today, audit writes are a separate step after the business Tx (not inside it), to keep head contention out of the
  ledger path.

---

## 3. Tenant and person isolation without RLS

### 3.1 One data-access module

- New package `remediation/store/` is the **only** code that talks to DynamoDB. It exposes repositories that take a
  scope object: `TenantScope(tenant_id, account_id|None)`, `PersonScope(account_id)`, `PreAuthScope()`, `SystemScope(
  purpose)`. Key builders derive every PK from the scope, never from caller-supplied strings; methods that accept an id
  (project, job) check that the resolved item's PK prefix equals the scope's prefix before returning.
- The SECURITY DEFINER functions become explicit `PreAuthScope` / `SystemScope` methods with the same narrow contracts
  (return one id, never a row; system-only paths refuse a person scope).
- A method that acts *as* a member (invite, set_role) takes its actor from the scope: a `TenantScope` must carry the
  verified principal's `account_id` and it must equal the actor argument; a tenant scope with no person attached
  (a bearer/service principal) is refused rather than trusted to name any member.
- A CI lint test fails if `boto3`, `dynamodb`, `Table(` or `TransactWriteItems` appears outside `remediation/store/`.

### 3.2 IAM LeadingKeys (defence in depth)

- Request-path Lambdas do not use their execution role for data. Per request (cached per warm container for the
  credential lifetime) they call `sts:AssumeRole` + `sts:TagSession` on a data role with session tags `tenant_id`,
  `account_id`, `email_key`, `identity_key`. The data role policy allows `GetItem/Query/PutItem/UpdateItem/DeleteItem/
  ConditionCheckItem/TransactWriteItems` on `main` and `ledger` only with `ForAllValues:StringLike`
  `dynamodb:LeadingKeys` in `["T#${aws:PrincipalTag/tenant_id}*", "A#${aws:PrincipalTag/account_id}*",
  "U#E#${aws:PrincipalTag/email_key}*", "U#I#${aws:PrincipalTag/identity_key}*", "U#P#${...ek}#${...ik}*"]`.
  LeadingKeys and policy-variable substitution are VERIFIED; using `StringLike` with a wildcard prefix and how
  LeadingKeys applies to GSI queries are **UNVERIFIED** and are the first thing the isolation spike tests in the IAM
  policy simulator and the deployed stack.
- **Index grants:** the scoped data role may `Query` the base tables and `main` `index/GSI2` only (tenant-led:
  `T#t#FIND`, `T#t#JOBS`). It has no grant on the system-only indexes (`main` GSI1 `TENANTS`/`DEP#`/`Q#`, `main` GSI3
  `LEASE#`, `ledger` GSI1 `REAP#`/`REQS#`, `billing` GSI1 `EXP#`). So the unverified behaviour of LeadingKeys on GSI
  queries is defence in depth, not load-bearing.
- **Credential bootstrap order:** the `email_key`/`identity_key` tags come from `keys_for`, which reads `A#a/PROFILE`
  and `A#a/IDENT#*`. The pre-auth role may read both; the `api` Lambda resolves the person (session or token), computes
  the keys under the pre-auth role, then assumes the tagged data role. Cached credentials are keyed by the full
  (tenant, account, email_key, identity_key) tuple and expire with the STS session (15 min [my call]).
- **Pre-auth role** (sign-in, session lookup, invitation accept, Cognito triggers): only the global sentinel prefixes
  (`EMAIL#`, `IDENT#`, `SESS#`, `INVTOK#`, `TOMB#`) and `A#*/PROFILE` reads; these are not tenant-led so LeadingKeys
  cannot bind them to a tenant; the narrowness of the role and the module contract are the control.
- **System roles**, one per job: ledger reaper (ledger `REAP#` GSI + reservation release + job ConditionCheck), plan
  sweep (billing), queue sweeper/dispatcher (`Q#`, `LEASE#` GSIs, job items, tenant meta), billing webhook (billing
  table + `A#*/PLAN`), advisory fan-out (`DEP#` GSI + finding writes), audit append (audit table only).
- Each job run (CodeBuild) assumes the tagged data role for **its** job's tenant/person; its own role can only do that
  plus logs and its S3 prefix.

### 3.3 Proving isolation

1. **Contract suite** `tests/store_contract.py` run against the in-memory fake and DynamoDB Local (the same pattern as
   `tests/billing_contract.py`).
2. **Cross-tenant property tests** (Hypothesis): generate tenants A and B, people in each, random projects, jobs,
   findings, approvals, invitations, usage. For every repository read under A's scope, assert no returned item belongs
   to B; for every write under A's scope given B's ids, assert refusal and no change in B (snapshot diff of all of B's
   items before/after). Also person-vs-person for ledger, usage requests, billing and sessions (Review Focus item 5).
3. **Lint test** of 3.1.
4. **IAM tests (deployed stack only):** DynamoDB Local does not enforce IAM (UNVERIFIED but stated so in its docs
   historically), so the IAM half is a gated test against `dev`: assume the data role tagged for A and attempt GetItem,
   Query, Put and a Tx on B's keys, expecting `AccessDeniedException` on each; plus the pre-auth role attempting a
   `T#` key.
5. **MCP isolation:** a client with A's token passes B's `project_id`/`job_id` to every tool; expect `not_found`, and
   a forged `_ctx` argument is stripped and rejected (section 6.4).

---

## 4. Compute topology

### 4.1 Overview

```
Browser -> Amplify (static site + /app) --rewrite /api/*--> API Gateway (REST, regional) -> Lambda "api" (FastAPI)
MCP client -> AgentCore Gateway (JWT inbound, REQUEST/RESPONSE interceptor Lambda) -> Lambda targets "mcp-read", "mcp-act"
Billing provider -> API Gateway /webhooks/billing/{provider} -> Lambda "billing-webhook" (system role)
SCM provider -> API Gateway /webhooks/scm/{provider}/{connection} -> Lambda "scm-webhook"
main stream -> Lambda "dispatcher" -> CodeBuild "fix-job" (runs pipeline; DockerSandbox; calls AgentCore Runtime "fixer")
CodeBuild state change (EventBridge) -> Lambda "job-events" (fail/complete fallback)
EventBridge Scheduler -> "usage-reaper" (10 min), "plan-sweep" (15 min), "queue-sweeper" (1 min),
                         "advisory-sync" (hourly incremental Lambda; bulk sync as a CodeBuild job), "audit-anchor" (hourly)
advisories stream -> "advisory-fanout" -> findings + SES/in-app notifications
Cognito triggers -> "cognito-pre-token" (claims), "github-oidc-shim" (if Q4 = keep GitHub login)
```

### 4.2 Lambdas and API Gateway routes

- `api`: existing FastAPI app behind Lambda Web Adapter or Mangum [my call: Mangum, no extra layer]. Routes unchanged:
  `/auth/login|callback|logout|me`, `/api/projects`, `/api/projects/{pid}/scan`, `/api/findings`, `/api/jobs`,
  `/api/jobs/{jid}`, `/api/approvals`, `/api/approvals/{jid}/{kind}`, `/api/jobs/{jid}/open-pr`, `/v1/usage`,
  `/v1/usage/requests`, `/v1/admin/usage/requests[/{rid}/decide]`, `/v1/billing/checkout`, `/v1/billing/portal`, plus
  Task 11/18 routes (`/v1/scm/connections...`, `PUT /v1/projects/{id}/settings`). `/metrics` (Prometheus) is replaced
  by CloudWatch Embedded Metric Format from `obs.py`.
- `billing-webhook` and `scm-webhook` are separate functions (system roles, reserved concurrency, raw body for HMAC).
- `/api/projects/{pid}/scan` (`find_affected`) clones the repo and scans declarations: fine in Lambda for typical repos
  (10 GB `/tmp`, 15 min, VERIFIED); oversize repos are refused with a typed error or routed to CodeBuild [my call].
- API type: **REST API** [my call] for WAF attachment and request validation; HTTP API is cheaper per request but
  (UNVERIFIED) cannot attach WAF. Per-person rate limits are enforced in-app with DynamoDB token buckets regardless.
- **Cold starts:** Python Lambda with boto3 + FastAPI: roughly 0.5-2 s cold (UNVERIFIED range). Mitigations: lazy
  imports, one shared `store` client, Lambda SnapStart for Python if available in us-east-1 (UNVERIFIED), no
  provisioned concurrency by default (fixed cost).
- **Concurrency:** account Lambda concurrency default is 1000 but new accounts can be lower (UNVERIFIED for this
  account; preflight reads the Service Quotas value, read-only, at deploy time with approval). Reserved concurrency:
  webhook 10, reaper/sweeps 1 each (single-flight), dispatcher 5.

### 4.3 Where the fix job runs (honest comparison)

The pipeline clones a repo, runs ecosystem tool-chains (npm, pip, Maven, Gradle, .NET, Cargo, Go, Composer, Bundler,
Meteor) for clean-room install, build, tests and rescan, inside `DockerSandbox` (no credentials, read-only root, caps
dropped, network with no route except the allowlisting `egress_proxy.py` to registry hosts). Max wall-clock 30 min.

| Option | Fit | Facts |
|---|---|---|
| Lambda | No | 15 min cap; no Docker (VERIFIED: even CodeBuild's Lambda compute mode cannot build Docker images and caps at 15 min) |
| AgentCore Code Interpreter | No for gates | 2 vCPU / 8 GB, 10 GB disk, async up to 8 h (VERIFIED); network modes: Sandbox (only S3), Public (internet, no allowlist), VPC (VERIFIED). Pre-built runtimes are Python/JavaScript/TypeScript (VERIFIED in FAQ); custom images UNVERIFIED. Public mode loses the registry allowlist; Sandbox mode cannot reach registries; VPC mode needs NAT/endpoints (fixed cost) to reach registries |
| AgentCore Runtime | Possible later, per ecosystem | microVM per session, 2 vCPU / 8 GB, image max 2 GB, async up to 8 h, 1 GB session storage (VERIFIED). One multi-toolchain image will exceed 2 GB; per-ecosystem runtimes might fit; scratch disk size UNVERIFIED; egress control again needs VPC mode |
| **CodeBuild (EC2 on-demand, privileged)** | **Yes** | timeout 5-2160 min (VERIFIED), per-minute billing (UNVERIFIED price), custom ECR image, Docker available, so today's `DockerSandbox` + egress proxy work unchanged without a VPC or NAT |
| Fargate | Possible | no privileged Docker, sandbox would need redesign; per-second billing |

**Decision [my call, open question Q1]:** each fix job is one CodeBuild build of the existing worker image running
`remediation run-job <tenant> <job>`: it claims the lease, heartbeats, runs the pipeline with `DockerSandbox`, writes the
evidence to S3, completes. **AgentCore Runtime hosts the agents**: the fixer (`agents/fixer.py` is already tool-less,
text in -> JSON edits out, EditGate stays deterministic in the job) behind a new `LLMClient` implementation
`AgentCoreRuntimeLLM` (SigV4 `InvokeAgentRuntime`; the runtime calls Bedrock), and the advisory explainer used by the
MCP `advisory_explain` tool. Code Interpreter is not used for gates; a later spike can evaluate Runtime-per-ecosystem.

Required controls in the build: the sandbox container's proxy must refuse `169.254.0.0/16` and link-local (CodeBuild
exposes role credentials via a container credentials endpoint, UNVERIFIED address), and a test asserts a sandboxed
`curl` to it fails. Build concurrency quota per account may be low for new accounts (UNVERIFIED); the dispatcher
respects a global cap stored in config and leaves jobs queued.

### 4.4 Advisory sync

Incremental sync (OSV/GHSA deltas) runs hourly in Lambda under 15 min; the initial bulk OSV import and drift checks run
as a CodeBuild job writing to `advisories` with self-imposed rate limiting. `VulnStore` gains a DynamoDB-backed
provider: `lookup(eco, pkg, ver)` = Query `PKG#eco#name`, range evaluation unchanged in Python; the CodeBuild job can
instead load a nightly S3 snapshot for speed.

---

## 5. Authentication and authorisation

### 5.1 Web sessions (Cognito OIDC)

- Cognito user pool (Essentials plan, needed for DCR and access-token customisation; UNVERIFIED price) with managed
  login, Google federation (VERIFIED supported), and GitHub login only via an OIDC shim (Q4). Email must be verified;
  for federated users the IdP's `email_verified` is attribute-mapped.
- The existing `/auth` flow stays: PKCE code flow against Cognito, server-side session item, `__Host-sid` HttpOnly
  SameSite=Lax cookie, CSRF token echoed in `x-csrf-token`. `__Host-` cookies need the UI and API on one origin:
  **Amplify rewrites `/api/*`, `/auth/*`, `/v1/*`, `/webhooks/*` to the API Gateway URL** (200 rewrite/proxy) so the
  browser sees one origin. Whether Amplify proxy rewrites pass `Set-Cookie` and `Cookie` unchanged is UNVERIFIED; the
  fallback is a CloudFront distribution with two origins (S3/Amplify and API Gateway) on one custom domain.
- `AccountStore.sign_in(provider, subject, ...)` keeps keying identities by the upstream provider and subject, taken
  from Cognito's `identities` claim (provider name + upstream user id), so the identity key is still the GitHub
  numeric id / Google sub, not the Cognito `sub`.

### 5.2 MCP inbound auth (AgentCore Gateway)

- Gateway `CustomJWTAuthorizer` with the Cognito discovery URL (VERIFIED: discovery URL, allowed audiences, allowed
  clients, allowed scopes, required custom claims; at least one must be set).
- Cognito access tokens carry `client_id` and `scope`, and the documented examples show no `aud` (VERIFIED by example,
  so "no aud" itself is UNVERIFIED). DCR-registered MCP clients have unpredictable client ids, so the authorizer uses
  **allowedScopes** = the resource-server scopes below. The existing `auth.TokenValidator` requires `aud`; for MCP the
  Gateway validates, and the interceptor re-verifies the signature with a scope-based mode added to `TokenValidator`.
- **Dynamic client registration:** Cognito supports RFC 7591 DCR, open or authenticated, Essentials/Plus (VERIFIED).
  [my call] authenticated registration is not usable by arbitrary MCP clients, so open registration is on, with a
  per-day registration cap enforced by alarm and a cleanup job deleting clients unused for 30 days (registered clients
  count toward the app-client quota, VERIFIED). AWS docs warn that the endpoint returns no scope challenge, so users
  configure scopes in their client (VERIFIED for the registry endpoint; assumed same for Gateway, UNVERIFIED).
  Whether Gateway serves OAuth protected-resource metadata for client discovery is UNVERIFIED (spike S1).
- Pre-token-generation trigger (V2) adds `arachne:account_id` to the access token after resolving the person through
  `PreAuthScope` (custom claims on access tokens need Essentials, UNVERIFIED).

### 5.3 Outbound SCM tokens (AgentCore Identity)

- GitLab, Bitbucket, Azure DevOps, and GitHub user-OAuth: OAuth2 credential providers in AgentCore Identity (GitHub
  has a built-in vendor `GithubOauth2`, VERIFIED; others via custom provider with discovery URL or manual endpoints,
  VERIFIED that both exist; per-vendor details UNVERIFIED). Each provider gets a unique callback URL (VERIFIED). Tokens
  live in the AgentCore token vault, bound to (workload identity, user).
- The person connects a provider from the web app: the API (trusted session) calls `GetWorkloadAccessTokenForUserId`
  with `userId = "cognito+<account_id>"` (VERIFIED pattern and its warning that the platform does not verify the id),
  then `GetResourceOauth2Token` to start 3LO. Only the `api` and `fix-job` roles may call `GetWorkloadAccessTokenFor
  UserId`, scoped to our workload identity; everything else has an explicit Deny (as the docs recommend). The job
  later retrieves the token of the connection's `created_by` person from the job record (never from client input).
- **GitHub App** (plan Task 12: PRs as the app with repo-level installation): installation tokens are not an AgentCore
  Identity vendor flow (UNVERIFIED that it cannot be modelled). [my call] keep `GitHubAppAuth` with the app private key
  in one Secrets Manager secret; AgentCore Identity is used for user-OAuth providers. Open question Q5.
- The token never enters the sandbox (existing `checkout` header-in-argv rule) and never appears in logs or audit.

### 5.4 Scopes

| Surface | Scope | Grants |
|---|---|---|
| Web session | role -> `ROLE_SCOPES` (unchanged) | owner/admin all; member read + `jobs:submit`; viewer read |
| MCP | `arachne-mcp/advisories.read` | `advisories_latest`, `advisories_search`, `advisory_explain` |
| MCP | `arachne-mcp/repos.read` | `repos_affected`, `job_status` |
| MCP | `arachne-mcp/fix.submit` | `fix_submit` |
| MCP | `arachne-mcp/pr.open` | `pr_open` |
| MCP (optional, Q3) | `arachne-mcp/approve` | `approval_decide` |
| Operator | `usage:admin` | only from operator tokens, never from a role (unchanged) |

Scope is necessary but not sufficient: the person's org role in the target tenant still applies (a viewer token with
`fix.submit` is refused), via the same `Principal.require` + `Entitlements.can` path.

---

## 6. MCP server

### 6.1 Shape

AgentCore Gateway is the MCP endpoint (`https://<gateway-id>.gateway.bedrock-agentcore.us-east-1.amazonaws.com`,
VERIFIED format). Two Lambda targets: `mcp-read` and `mcp-act` (separate roles; `mcp-act` can reach the ledger and
queue, `mcp-read` cannot write). Gateway prefixes tool names as `<target>___<tool>` (VERIFIED), so users see e.g.
`read___advisories_latest`; target names are kept short. Gateway quotas: 15-min invocation timeout, 6 MB payload,
200 TPS tool-call per account and per gateway, 5000 concurrent connections (VERIFIED, adjustable).

### 6.2 Tools

All outputs are JSON objects; every list is paginated with an opaque `cursor`. `org_id` defaults to the person's
personal organisation; membership is checked on every call.

| Tool | Input schema | Output | Scope | Rate limit [my call] | Metering |
|---|---|---|---|---|---|
| `advisories_latest` | `{since_cursor?: string, ecosystem?: enum, severity_min?: enum, limit?: int 1..100}` | `{items: [{id, aliases[], summary, severity, ecosystems[], packages[], modified, kev, epss}], next_cursor}` | advisories.read | 60/min/person | free |
| `advisories_search` | `{query?: string (CVE/GHSA/OSV id), ecosystem?: enum, package?: string, version?: string, limit?: int}` (at least one of query/package) | `{items: [{id, aliases, summary, severity, affected: bool|null, fixed_versions[], fix_state}], next_cursor}` | advisories.read | 60/min/person | free |
| `repos_affected` | `{org_id?: string, project_id?: string, kev_only?: bool, severity_min?: enum, limit?, cursor?}` | `{items: [{project_id, repo, package, version, advisory, fix_state, fixed_versions[], kev, epss, first_seen}], next_cursor}` | repos.read | 30/min/person | free |
| `advisory_explain` | `{advisory_id: string, project_id?: string, org_id?}` | `{advisory_id, summary, impact, fix_guidance, references[], explanation, generated_by, cached}` | advisories.read | 10/min, 50/day/person | free, LLM cost capped by rate and per-advisory cache (non-project explanations are shared) |
| `job_status` | `{job_id: string, org_id?}` | `{status, outcome, gates[], versions{}, evidence_url?, pr_url?}` | repos.read | 60/min/person | free |
| `fix_submit` | `{project_id: string, idempotency_key: string (8..128), org_id?, packages?: string[]}` | `{job_id, created, usage: {remaining, allowance, resets_at, plan}}` | fix.submit | 10/hour/person | **reserve** via `Entitlements.can('submit_job')` + ledger; refusal `{error: quota_exhausted, resets_at, options:[upgrade, request_more, wait]}` |
| `pr_open` | `{job_id: string, org_id?}` | `{url, created, usage}` | pr.open | 10/hour/person | **consume** at PR creation (1 PR = 1 use); refuses unless outcome `verified` and project mode/approval allow it |
| `approval_decide` (Q3) | `{job_id, kind: enum[open_pr, major_bump], approve: bool, note?}` | `{status}` | approve | 20/hour | none |

Errors are MCP tool results with `isError: true` and a JSON body `{error: <code>, ...}` using the existing codes
(`quota_exhausted`, `payments_not_enabled`, `not_a_member`, `org_frozen`, `feature_locked`, `repo_limit`, `not_found`,
`not_approved`, `rate_limited`, `busy`).

### 6.3 Entitlements

Action tools call the **same** `Service.submit` / `Service.open_pr` / `Entitlements.can` the web API uses (the choke
point does not fork). `pr_open` keeps today's rules: verified-only, approval per project mode, consume after the PR
exists, overage reported to billing when flagged. MCP cannot bypass `suggest` mode.

### 6.4 Tenant scoping through the Gateway

Gateway Lambda targets receive only the tool arguments as `event` and gateway metadata in `context.client_context.custom`
(VERIFIED: no caller identity). Therefore the **REQUEST interceptor is load-bearing**:

1. Gateway validates the JWT, then calls the interceptor with `passRequestHeaders: true` (VERIFIED field; headers carry
   the bearer, so the interceptor never logs headers).
2. The interceptor re-verifies the token (cached JWKS), resolves `account_id` (claim, else `PreAuthScope` lookup),
   checks the per-person rate-limit bucket, removes any client-supplied `_ctx` from `params.arguments`, and injects
   `_ctx = {account_id, scopes, iat, nonce, mcp_message_id}` plus `_sig = HMAC-SHA256(key, canonical(_ctx, tool,
   arguments))` with a key from Secrets Manager, returning it as `transformedGatewayRequest` (VERIFIED output shape).
   On `tools/list` the RESPONSE interceptor drops tools the token's scopes do not cover.
3. Target Lambdas accept a call only if `_sig` verifies, `iat` is within 60 s and the nonce is unused (nonce item with
   5-min TTL), then resolve the tenant from `org_id` + membership. Their resource policy allows invocation only by the
   gateway role. Interceptors may be retried (VERIFIED), so they are idempotent.

---

## 7. Migration plan: storage port

### 7.1 Ports

`remediation/store/ports.py` defines `typing.Protocol`s, each mirroring today's public methods so callers change
little: `AccountRepo` (sign-in lookups, create, link, profile, orgs, roles, invitations, deletion, tombstones),
`SessionRepo`, `ProjectRepo` (+ repo uniqueness), `ConnectionRepo`, `FindingRepo`, `JobQueue` (enqueue, find, claim,
heartbeat, complete, fail, reap, get, list, event, events, live_ids), `ApprovalRepo`, `UsageLedger` (reserve, transfer,
consume, release, mark_awaiting, status, reap, request_more, list_requests, grant, decline, is_overage, keys_for),
`PlanRepo`, `BillingRepo` (customer, record_event, mark_processed, apply_subscription, set_plan, expire, invoices,
usage_report), `AuditLog` (append, verify), `AdvisoryRepo`, `SyncRunRepo`, `WebhookDeliveryRepo`, `RateLimiter`.
`Service`, `Entitlements`, `BillingService`, `AccountStore`, `SessionStore`, `Ledger`, `Queue`, `mcp/server.py` and
the API routes depend on ports, not on `Database`.

Adapters: `store/memory.py` (in-memory fake: dicts plus a global lock that emulates conditional writes and transactions
faithfully, including "no two actions on one item"); `store/dynamo.py` (DynamoDB); `store/postgres.py` (thin wrapper
over today's SQL, **transitional**).

### 7.2 Transitional rule

The plan's constraint "existing 212 tests stay green after every task" holds by keeping the Postgres adapter until
DynamoDB parity: each port lands with Postgres + fake + DynamoDB Local behind the same contract suite. Cut-over (delete
Postgres adapter, Alembic migrations, `pg_urls` fixture) is a separate task requiring the owner's yes (Q7). There is no
production data to migrate (spec 7a: no real tenants); plans are seeded by the deploy.

### 7.3 Existing tasks

- **Task 11 (SCM connections and registry)** and **Task 18 (project modes)** must target the ports, with **no Alembic
  migrations**. Note the plan names `0006_scm_connections.py` and `0007_project_modes.py`, but `0006_job_account` and
  `0007_billing` already exist; those file names are void. Task 11's `credential_ref` becomes an AgentCore Identity
  provider name (user-OAuth) or a Secrets Manager name (GitHub App key / deploy key).
- Tasks 12-17 (adapters, webhooks), 19-20 (generated tests, auto_safe) are storage-agnostic except via ports; 20's
  `notifications.py` gets a `NotificationRepo` port and an SES `EmailSender`.
- Tasks 21-22 (UI) deploy to Amplify instead of FastAPI static; Task 23 e2e runs against local (fake store) and the
  deployed stack; Task 24 (Terraform) is replaced by the CDK tasks below.

### 7.4 Tests

DB-touching files (11) and their fate; the other 13 files do not touch the database and stay unchanged
(`test_eval_harness`, `test_gates_agents`, `test_github_guard`, `test_identity`, `test_languages`, `test_meteor`,
`test_misc`, `test_pipeline`, `test_resolver`, `test_scm_github`, `test_sync`, `test_testbed_support`, `test_vulndb`).

| File | Fate |
|---|---|
| `test_account_store.py` (30) | re-targeted: parametrised over fake / DynamoDB Local (/ Postgres until cut-over) |
| `test_sessions_api.py` (33) | re-targeted |
| `test_entitlements.py` (17) | re-targeted |
| `test_metering_flow.py` (28) | re-targeted |
| `test_billing_service.py` (37) | re-targeted; lock-specific assertions become version-conflict assertions |
| `test_billing_placeholder.py` (15) | re-targeted |
| `test_api_mcp_e2e.py` (18) | re-targeted; plus new Gateway-shaped tests (interceptor `_ctx`, tool-name prefix) |
| `test_ledger_concurrency.py` (13) | re-targeted: same 50-way race and month boundary, run on DynamoDB Local (transactions in DynamoDB Local UNVERIFIED; if unsupported, the race runs only against `dev`) and the fake |
| `test_db_queue.py` (8) | partly rewritten: SKIP LOCKED/advisory-lock specifics become lease-condition tests |
| `test_usage_sql.py` (29) | **rewritten** as `test_ledger_conditions.py` (SQL function and RLS mechanics have no analogue) |
| `test_accounts_schema.py` (7) | **rewritten** as `test_isolation_properties.py` + key-schema tests (RLS, migration down/up have no analogue) |

---

## 8. Deployment

### 8.1 Tool: AWS CDK (Python) [my call]

- Docs search found CloudFormation `AWS::BedrockAgentCore::Gateway` (with `InterceptorConfigurations`,
  `AuthorizerConfiguration`, `WafConfiguration`), `::Runtime`, `::CodeInterpreterCustom` and an L2 `Gateway` construct in
  `aws-cdk-lib.aws_bedrockagentcore` (VERIFIED). A Terraform `aws_bedrockagentcore_*` resource was **not found in AWS
  docs search** (that does not prove absence; confirm in the Terraform registry; the `awscc` provider could cover CFN
  types). Python matches the codebase; `cdk-nag` gives least-privilege checks in CI.
- The existing `infra/terraform` (RDS, VPC, per-tenant KMS/secrets) is retired after the owner approves; it was never
  applied.
- Resources CFN may not cover (AgentCore Identity OAuth2 credential providers with secrets; UNVERIFIED) are created by a
  CDK custom resource whose secret input is a Secrets Manager ARN, never a literal.

### 8.2 Layout

```
infra/cdk/app.py                 # envs: dev, prod (same account 471112802887, us-east-1, name-prefixed)
infra/cdk/stacks/data.py         # KMS keys, 5 DynamoDB tables, GSIs, TTL, PITR, deletion protection, S3 evidence/media buckets
infra/cdk/stacks/auth.py         # Cognito pool, domain, resource server scopes, DCR, triggers, Google IdP
infra/cdk/stacks/compute.py      # Lambdas, API Gateway REST, roles (data/pre-auth/system), schedules, CodeBuild project, ECR
infra/cdk/stacks/agentcore.py    # Gateway + targets + interceptors, Runtime (fixer, explainer), Identity providers
infra/cdk/stacks/web.py          # Amplify app, rewrites, custom headers (CSP), media path reservation
infra/cdk/stacks/ops.py          # alarms, dashboard, budget (alert-only), anomaly monitor, SES identity
infra/cdk/tests/                 # snapshot + cdk-nag + policy assertions
```

### 8.3 Environments

`dev` and `prod` in the one account, separated by name prefix, tags and IAM conditions on resource names [my call];
separate accounts later is recommended (Q8). No per-PR ephemeral stacks (cost and AgentCore quotas).

### 8.4 Security baseline

- KMS: one CMK each for data (DynamoDB tables), evidence (S3), secrets, audit (existing); tenant separation by
  **encryption context** (`tenant_id`) on S3 objects and secrets, not per-tenant keys (per-tenant keys are a monthly
  fixed cost per tenant; offer as a King-plan feature, Q9). Key rotation on.
- Least-privilege roles per Lambda (3.2), no wildcard actions on data, `iam:PassRole` only for named roles, Gateway
  execution role may invoke only its targets and interceptor.
- Deploy identity: `aadhi_system` should hold only `sts:AssumeRole` on the CDK bootstrap roles (with MFA), not broad
  rights; CDK deploys through the bootstrap roles [my call].
- Secrets (Cognito Google client secret, GitHub App key, OAuth client secrets, interceptor HMAC key, placeholder
  billing signing key) are created **by the owner** with `aws secretsmanager create-secret`/console; CDK references
  them by name; values are never CDK parameters, outputs, logs or commit content. Tooling never echoes them.
- Backups: PITR on every table (35-day window, UNVERIFIED number); AWS Backup daily for `ledger`, `billing`, `audit`
  with 90-day retention [my call]; S3 versioning; deletion protection on tables and the audit bucket's Object Lock.
- TTLs: sessions, invite tokens, tombstones, webhook deliveries, job events, rate buckets, interceptor nonces, inbox
  (after processing). Never on ledger, audit, subscriptions, account plans.

### 8.5 Budget (alert-only, no cap)

AWS Budgets monthly cost budget with notifications only (no budget actions): actual 50/80/100% and forecasted 100% of
an owner-chosen figure (suggest $50/month for dev+prod pre-launch, Q10), email to the owner; plus Cost Anomaly
Detection monitor. Nothing stops or throttles spend, per the owner's directive.

### 8.6 Deployment steps (each gated by explicit owner approval)

1. Owner reviews this spec and answers section 10.3.
2. `cdk synth` + `cdk-nag` + unit tests locally; no AWS calls.
3. Read-only preflight with approval: `sts get-caller-identity`, service quotas (Lambda concurrency, CodeBuild
   concurrency, AgentCore), Bedrock model access in us-east-1.
4. `cdk bootstrap` (approval).
5. `cdk diff dev` shown to the owner; `cdk deploy dev --require-approval broadening` only after an explicit "yes".
6. Owner creates secret values; smoke tests; E2E (section 9) with approval.
7. Same for `prod`, separately approved. SES production access and DNS/domain are owner actions.

---

## 9. End-to-end test plan (deployed `dev` stack, gated)

### 9.1 Setup
Throwaway GitHub org and the existing private vulnerable test repo; a test Cognito user per scenario (Google test
accounts or Cognito-native users in `dev` only); placeholder billing provider enabled in `dev`; Bedrock model access.

### 9.2 Scenarios
1. **Sign-in and isolation:** two people A and B; A cannot see B's org, projects, usage (API) — plus the IAM
   LeadingKeys denial tests of 3.3.
2. **Connect and scan:** A connects GitHub (AgentCore Identity 3LO), allowlists the test repo, scans; findings appear.
3. **Submit -> fix -> PR:** mode `create_with_approval`; submit; CodeBuild runs the pipeline (fixer via Runtime);
   outcome `verified`; human approves in UI; PR opened; usage shows 2 of 3 left.
4. **Usage limit:** two more PRs; the fourth `fix_submit` returns `quota_exhausted` with `resets_at` and three options;
   50 parallel reserves from a script at allowance 3 produce exactly 3 reservations (the remainder `quota_exhausted` or
   `busy`, never a 4th).
5. **Billing webhook:** placeholder checkout -> signed `active` webhook -> plan Weaver -> overage allowed when payments
   enabled; replayed and out-of-order events change nothing; `past_due` then sweep after grace -> Hatchling;
   reactivation racing the sweep wins.
6. **Reaper:** a job killed mid-run (stop the build) -> lease reaped -> retry; a reservation past max age without a live
   lease is released; a live one is kept.
7. **MCP via a real client:** the MCP Python SDK client (OAuth with DCR against Cognito) and one off-the-shelf client
   (e.g. Claude Code `claude mcp add --transport http`): `tools/list` filtered by scope; `advisories_latest` cursor
   paging; `advisories_search` by CVE and package; `repos_affected`; `advisory_explain`; `fix_submit` + `pr_open`
   metered (one use per PR); forged `_ctx` rejected; B's ids refused; rate limit returns `rate_limited`.
8. **Audit:** every chain verifies; anchor in S3 matches the head.

### 9.3 Teardown
Close test PRs, delete test branches, delete DCR clients, leave tables (TTL cleans ephemeral items).

### 9.4 Cost notes (all UNVERIFIED; check the AWS Pricing Calculator before deploying)
Per full E2E run: about 4-6 CodeBuild builds of ~10 min on a small/medium Linux instance (order of cents each), Bedrock
tokens for fixer/explainer (the dominant and unmeasured cost; cap per run), a few thousand DynamoDB request units
(transactional writes count double), negligible Lambda/API Gateway/Gateway calls. Expect well under $5 per run; idle
monthly floor for dev+prod is driven by KMS keys (~4 per env), secrets (~6), Cognito Essentials MAU beyond any free
tier, CloudWatch alarms/dashboard, PITR/backup storage, Route 53 zone, optional WAF: order of $10-40/month before
traffic. No NAT gateway, no provisioned concurrency, no always-on compute.

---

## 10. Risks, gaps, open questions, task breakdown

### 10.1 Risks
- **Fake drift:** the in-memory fake must emulate DynamoDB conditional/transaction semantics; mitigated by running the
  same contract suite on DynamoDB Local and, gated, on `dev`.
- **Optimistic contention:** heavy parallel use by one person or one audit chain causes retries; bounded, surfaced as
  `busy`, measured in E2E.
- **Gateway identity propagation** depends on the interceptor; a misconfigured interceptor fails closed (targets reject
  unsigned calls).
- **AgentCore maturity / quota changes:** Gateway, Identity and Runtime behaviour verified today may change; pin SDK
  versions, re-verify at deploy.
- **CodeBuild runs untrusted install scripts** in a privileged build: protected by the existing unprivileged,
  no-route sandbox container + proxy; the credential endpoint block is a must-pass test.
- **Cognito DCR open registration** can be abused to create app clients; capped and cleaned.
- **Cost:** Bedrock tokens unmeasured; no spend cap by directive; alerts only.

### 10.2 Honest gaps
- Exactly-once audit with the business write is not provided (same as today).
- Seat/repo limits can be exceeded by one under multi-owner races (same as today).
- DynamoDB Local does not prove IAM isolation; only the deployed test does.
- LeadingKeys with wildcard prefixes is UNVERIFIED until spike S3 (load-bearing for base-table isolation). Its
  behaviour on GSI queries is also UNVERIFIED but only defence in depth, because the data role has no grant on the
  system-only indexes (3.2).
- Amplify proxy cookie behaviour, Gateway protected-resource metadata, Cognito `aud`, DynamoDB Local transactions,
  SnapStart for Python, all prices: UNVERIFIED (Appendix A).
- GitHub App installation tokens stay outside AgentCore Identity.

### 10.3 Open questions for the owner
- **Q1** Fix jobs run in **CodeBuild** (existing Docker sandbox + egress proxy) while AgentCore Runtime hosts only the
  LLM agents (fixer, explainer); Code Interpreter is not used for gates. Accept?
- **Q2** "DynamoDB for everything": may **S3 hold blobs** (evidence bundles, diffs, raw OSV, logs) with DynamoDB
  pointers, given the 400 KB item limit?
- **Q3** May a user's **own LLM client approve** PRs (optional `approve` scope, off by default), or must approvals in
  `create_with_approval` stay human-in-the-web-UI?
- **Q4** GitHub **login**: build an OIDC shim for Cognito, or offer Google + email login only and keep GitHub as an SCM
  connection?
- **Q5** GitHub PRs as the **GitHub App** (custom installation tokens, one secret) or as the user via AgentCore Identity
  OAuth?
- **Q6** Org names stay non-unique per migration 0003, or unique per owner?
- **Q7** Keep the Postgres adapter until DynamoDB parity, then delete it (and Alembic) with your approval?
- **Q8** dev and prod in one account now, separate accounts later?
- **Q9** Per-tenant KMS keys only as a paid feature (shared key + encryption context otherwise)?
- **Q10** Budget alert figure (suggest $50/month) and the alert email.
- **Q11** Does `advisory_explain` (LLM cost, no PR) stay free with rate limits, or count toward uses?

### 10.4 Task breakdown (small, reviewable, subagent-sized)

Spikes need owner approval for any AWS call; everything else is local.

| ID | Task | Depends on |
|---|---|---|
| S1 | Spike (dev, approved): Gateway + Cognito DCR + interceptor with a real MCP client; confirm `aud`, scopes, PRM discovery | owner answers |
| S2 | Spike (dev, approved): CodeBuild job image runs `DockerSandbox` + egress proxy; credential endpoint unreachable from sandbox | owner answers |
| S3 | Spike (dev, approved): IAM LeadingKeys with `StringLike` prefixes and GSI queries; DynamoDB Local transaction support | - |
| P1 | `store/ports.py` + in-memory fake skeleton + `tests/store_contract.py` harness; Postgres adapter wraps current SQL | - |
| P2 | Accounts + sessions onto ports (behaviour unchanged, 212 tests green) | P1 |
| P3 | Ledger port + fake + contract (race, month boundary, transfer, reap, grants) | P1 |
| P4 | Queue + approvals port + fake + contract (lease, heartbeat, backoff, dead-letter, tenant cap) | P1 |
| P5 | Billing port + fake + contract (inbox, ordering, expiry race, overage) | P1, P3 |
| P6 | Audit port (per-chain) + fake + contract | P1 |
| P7 | Service, Entitlements, BillingService, MCP server, routes depend only on ports | P2-P6 |
| D1 | DynamoDB key-schema module, table definitions shared with CDK, DynamoDB Local fixture | P1 |
| D2 | DynamoDB accounts/sessions adapter | D1, P2 |
| D3 | DynamoDB ledger adapter (union counters, optimistic Tx, reaper) | D1, P3, S3 |
| D4 | DynamoDB queue adapter (claim/lease/heartbeat/sweeper) | D1, P4 |
| D5 | DynamoDB billing adapter | D1, P5 |
| D6 | DynamoDB audit adapter + S3 anchor | D1, P6 |
| D7 | Advisories table repo, sync writer, feed cursor, `VulnStore` DynamoDB provider | D1 |
| D8 | Scoped-credential vendor (STS session tags), store lint test, isolation property tests | D2-D6 |
| T11 | SCM connections + registry on ports (replaces plan Task 11, no migration); AgentCore Identity token provider | P7, D2 |
| T18 | Project modes + generate_tests on ports (replaces plan Task 18, no migration) | P7 |
| C1 | Lambda entrypoints: `api` (Mangum), billing/SCM webhooks; EMF metrics in `obs.py` | P7 |
| C2 | Dispatcher, `run-job` CodeBuild entrypoint, job-events handler | D4, S2 |
| C3 | Scheduled handlers: usage reaper, plan sweep, queue sweeper, sync, audit anchor, queue counter reconcile | D3-D6 |
| C4 | `AgentCoreRuntimeLLM` client + fixer and explainer Runtime agents | P7 |
| M1 | MCP read tools Lambda + schemas + pagination | D7, D8 |
| M2 | MCP action tools Lambda (submit/pr_open via Service, metered) | M1, D3, D4 |
| M3 | Gateway REQUEST/RESPONSE interceptor (`_ctx` signing, scope filtering, rate limits) | M1, S1 |
| A1 | Cognito pool, scopes, DCR, pre-token trigger, Google IdP (and GitHub shim if Q4) | S1 |
| I1 | CDK app skeleton, data stack (KMS, tables, TTL, PITR, buckets), cdk-nag | D1 |
| I2 | CDK compute stack (Lambdas, REST API, roles, schedules, CodeBuild, ECR) | I1, C1-C3 |
| I3 | CDK AgentCore stack (Gateway, targets, interceptors, Runtime, Identity providers) | I2, M1-M3, C4, A1 |
| I4 | Amplify hosting, same-origin rewrites, CSP, media path reservation | I2 |
| O1 | Alarms, dashboard, alert-only budget, anomaly monitor, runbook updates | I2 |
| E1 | Deployed E2E suite (section 9), gated by owner approval per run | I1-I4, O1 |
| X1 | Retire Postgres adapter, Alembic, `infra/terraform` (owner approval, Q7) | E1 |

---

## Appendix A: verification log (AWS facts)

| Fact | Status | Source |
|---|---|---|
| Runtime: request timeout 15 min; payload 100 MB; async jobs 8 h (microVM); image max 2 GB; 2 vCPU/8 GB per session; 1 GB session storage; new-session rate 25 TPS; idle 15 min default, max lifetime 8 h | VERIFIED | docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html |
| Gateway: invocation timeout 15 min; payload 6 MB; 200 TPS tool calls account/gateway; 100 targets; 5000 concurrent connections; URL format | VERIFIED | same page (a 2026 AWS blog says 5 min; the quotas page is taken as authoritative) |
| Code Interpreter: 2 vCPU/8 GB, 10 GB disk, 15 min sync, 8 h async; network modes Sandbox(S3 only)/Public/VPC; pre-built Python/JS/TS | VERIFIED | bedrock-agentcore-limits.html; devguide/code-interpreter-resource-management.html; aws.amazon.com/bedrock/agentcore/faqs |
| Inbound JWT authorizer fields (discovery URL, audiences, clients, scopes, custom claims) | VERIFIED | devguide/inbound-jwt-authorizer.md |
| Lambda target receives args only; context has gateway metadata only; tool names prefixed `target___tool` | VERIFIED | devguide/gateway-add-target-lambda.md |
| Interceptors: one REQUEST + one RESPONSE; `passRequestHeaders`; may be retried; `transformedGatewayRequest` output | VERIFIED | devguide/gateway-interceptors.html, gateway-interceptors-types.html, AWS security blog |
| Identity: GitHub vendor `GithubOauth2`; unique callback URL per provider; custom providers via discovery URL or manual; `GetWorkloadAccessTokenForUserId` semantics and recommended Deny | VERIFIED | devguide/identity-idp-github.md, get-workload-access-token.md, identity-add-oauth-client-custom.html |
| Cognito DCR (RFC 7591), Essentials/Plus, open vs authenticated, counts toward app-client quota | VERIFIED | cognito/latest/developerguide/cognito-user-pools-dynamic-client-registration.html |
| Cognito social IdPs: Google, Facebook, Amazon, Apple (+ OIDC, SAML); GitHub not built in | VERIFIED | cognito-user-pools-social-idp.html |
| Cognito access tokens carry `client_id`, `scope` (no `aud` in examples) | example VERIFIED; absence UNVERIFIED | verifiedpermissions cognito-map-token-to-schema.html |
| TransactWriteItems: 100 items, 4 MB, no two actions on one item, cross-table same account/region, indexes not usable, ClientRequestToken 10 min + mismatch error, stream records not atomic/ordered | VERIFIED | amazondynamodb APIReference API_TransactWriteItems.html; developerguide transaction-apis.html; prescriptive-guidance modernization-rdbms-dynamodb |
| Transactional writes use two operations per item | VERIFIED (AWS blog) | aws.amazon.com/blogs/database/optimize-amazon-dynamodb-transaction-resilience |
| `dynamodb:LeadingKeys` with policy variables | VERIFIED | repost.aws knowledge-center dynamodb-table-restrict-attributes; AWS security blog |
| LeadingKeys with `StringLike` wildcard prefixes; behaviour on GSI queries | UNVERIFIED | spike S3 |
| CodeBuild timeout 5-2160 min; Lambda compute mode 15 min and no Docker builds | VERIFIED | codebuild/latest/userguide/create-project.html; AWS DevOps blog |
| Lambda `/tmp` up to 10,240 MB | VERIFIED | AWS news blog |
| CFN `AWS::BedrockAgentCore::Gateway` (interceptors, authorizer, WAF config), `::Runtime`, `::CodeInterpreterCustom`; CDK L2 `Gateway` | VERIFIED | CFN template reference; CDK API reference |
| Terraform AgentCore resources | not found in AWS docs search; UNVERIFIED | Terraform registry to check |
| DynamoDB Local supports transactions; does not enforce IAM | UNVERIFIED | spike S3 |
| 400 KB item limit; PITR 35 days; TTL deletion delay; EventBridge Scheduler 1-min minimum; Lambda SnapStart for Python; HTTP API cannot attach WAF; new-account Lambda/CodeBuild concurrency; Amplify proxy rewrite cookie pass-through; all prices | UNVERIFIED (long-standing or inferred) | confirm before relying |

## Appendix B: access-pattern table

| Code path (today) | Operation (DynamoDB) | Table / keys | Scope |
|---|---|---|---|
| `account_by_identity` | GetItem sentinel, GetItem profile (live) | main `IDENT#p#s`, `A#a/PROFILE` | pre-auth |
| `account_by_email` | GetItem sentinel | main `EMAIL#<exact>` | pre-auth |
| `create_account_with_personal_org` | Tx 7 items | main | pre-auth (writes person scope items for new id) |
| tombstone check in `sign_in` | BatchGetItem | main `TOMB#k/P#period` | pre-auth |
| `_link` | Tx: ConditionCheck profile live, Put sentinel, Put `A#a/IDENT#..` | main | person |
| `_load` / `get` | GetItem | main `A#a/PROFILE` | person |
| `create_org` | Tx: tenant meta + 2 membership items | main | person + new tenant |
| `_role_of`, `_owner_count`, `is_frozen` | GetItem | main `T#t/MEM#a`, `T#t/META` | tenant |
| `invite` | Tx: ConditionCheck meta `owner_count>0`, Put invite, Put `INVTOK#h` | main | tenant (+ pre-auth sentinel write by api role) |
| `accept_invite` | Tx per 1.3 | main | person + pre-auth |
| `set_role` | Query `T#t MEM#`, Tx update 2 items + meta | main | tenant |
| `delete_account` | core Tx (profile, email/identity sentinels, identity items, tombstones; <= 32 identities); then cleanup Txs of <= 100 actions (memberships + tenant meta, sessions), resumable; `finish_deletions` = Query GSI1 `ACCTDEL` | main | person / system (sweep) |
| `purge_expired_tombstones` | TTL | main | - |
| `SessionStore.create/lookup/revoke/memberships/principal`, `revoke_all` | Tx (Check + Put x2) / GetItem x2 / Tx (Update cond + Delete) / Query `A#a MEM#` / GetItem x2; Query `A#a SESS#` + Delete pairs | main | person or system / pre-auth |
| `Ledger.keys_for` | GetItem + Query Limit 1 | main | person |
| `reserve`, `transfer`, `consume`, `release`, `mark_awaiting` | section 2.1 | ledger (+ billing checks, main job check) | person (ledger tags) |
| `status` | TransactGetItems 3 counters + plan | ledger, billing | person |
| `reap` | Query `REAP#<shard>`, Tx per item | ledger + main | system |
| `request_more`, `list_requests`, `grant`, `decline`, `is_overage` | Tx / Query GSI1 `REQS#status` / Tx / Update cond / GetItem | ledger | person / system |
| `Entitlements._is_member`, `_plan`, `_paying`, `_owned_tenants`, `_count_owned`, `_seats` | GetItem / GetItem / GetItem / Query / Query COUNT / Query | main, billing | person + tenant |
| `BillingService.checkout/portal/_ensure_customer` | GetItem plan, profile, customer; Put customer | billing, main | person / billing-system |
| `apply_event`, `_ignore`, `_process` | section 2.3 | billing | billing-system |
| `report_overage` / placeholder `billing_usage_report` | Put `UREP#key` cond | billing | billing-system |
| `sweep` / `billing_expire` | section 2.4 | billing | system |
| `billing_record_invoice` | Tx: sentinel `INV#id` (same account) + Put invoice | billing | billing-system |
| `Queue.enqueue/find` | Tx (2.1 last bullet) / GetItem `IDEMP#key` | main, ledger | tenant + person |
| `claim`, `heartbeat`, `complete`, `fail`, `reap`, `live_ids` | section 2.2 | main | system / job-scoped |
| `Queue.get`, `list`, `event`, `events` | GetItem / Query GSI2 `T#t#JOBS` desc / Put / Query | main | tenant |
| `Service._project`, `find_affected` (findings upsert), `propose_version` | GetItem / UpdateItem per finding / GetItem | main | tenant |
| `execute_job` approvals insert | Put `APPR#j#kind` cond not exists | main | job-scoped |
| `decide`, `_reopen_approval`, `approvals` | Update cond `status=pending` / Update cond `approved` / Query `begins_with APPR#` filter status | main | tenant |
| `open_pr` | GetItem job, approval, project; consume | main, ledger | tenant + person |
| `check_add_project` | GetItem `REPO#repo` | main | tenant |
| `add_project` | Tx: `REPO#` sentinel + project + `A#actor/LIMITS` | main | tenant |
| `record_sync_run`, `db_last_sync`, `data_status` | Put / Query desc | main `SYNC#source` | system |
| `create_tenant`, `list_tenants` | Put meta / Query GSI1 `TENANTS` | main | system |
| `audit`, `audit_verify` | section 2.7 | audit | audit-append / system |
| webhook (GitHub) dedupe | Put `WHD#id` cond | main | system (tenant from path) |
| `VulnStore.lookup/enrich`, MCP advisories | Query `PKG#`, GetItem `ALIAS#`, `CVE#`, Query GSI1 `FEED#` | advisories | any authenticated (read-only) |
| advisory fan-out | Query GSI1 `DEP#eco#name`, Update findings | main | system |

## Appendix C: Owner decisions (2026-11-11)
- S3 is allowed for large objects (evidence bundles, diffs, raw advisory feeds); DynamoDB holds all records and metadata and references blobs by key.
- Fix jobs run in CodeBuild per job; AgentCore Runtime hosts only the LLM agents. Code Interpreter is not used as the gate sandbox (cannot restrict package registries).
- Login: Cognito with email and Google. GitHub is a repo connection (GitHub App) only, not a login method.
