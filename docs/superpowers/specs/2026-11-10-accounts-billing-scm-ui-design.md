# Accounts, Metering, Billing Seam, Multi-SCM and the Spider UI: Design

Status: DRAFT for approval. Nothing in this document has been built.
Product name "Arachne" is a placeholder.

## 1. Intent

The engine (sync, plan, fix, five gates, evidence, PR) exists and is tested against a
private vulnerable test repo. What does not exist is the product around it: people cannot
sign in, connect their own source control, be limited or billed, or see the spider UI.

This project adds that product layer, built to production standard (security, tests,
observability, runbooks, migrations, infra-as-code), with exactly one thing left as a
placeholder: the **payment gateway**.

Why: the owner wants to sell this. The sales hook is *proof, not alerts*: a pull request
carrying an evidence bundle. Monetisation is gated on accounts and metering, so those must
be correct and abuse-resistant before any money moves.

## 2. Goals

1. **Login-gated product.** Anonymous visitors see the marketing/scroll site only. The
   "Connect repo" step and everything behind it exist only for signed-in accounts.
2. **Accounts and organisations.** Sign in with GitHub, GitLab or Google (verified email
   required). An account belongs to one or more organisations (tenants); quota and billing
   attach to the **account that owns the organisation** (see 5.1).
3. **Free allowance.** Each account gets **3 free "uses" per calendar month (UTC)**. When
   exhausted the UI shows "Upgrade or wait until <1st of next month>" and the API refuses
   new billable jobs with a typed error. Scans and suggestions stay available.
4. **Metering that cannot be gamed or double-spent**: reserve at job start, consume at PR
   open, release on failure or unverifiable outcome (see 5.2).
5. **Plans and entitlements** (Hatchling free, Weaver, Warden, King) as data, not code.
6. **Payment-gateway seam with a placeholder provider** (see 6). Everything on both sides of
   the seam is real and tested; only the provider adapter is a stub.
7. **Multi-SCM connect**: GitHub (exists, becomes GitHub App based), GitLab, Bitbucket,
   Azure DevOps, plus a generic deploy-key / self-hosted-runner fallback. Read code, open
   PR/MR with the evidence bundle.
8. **Code-creation control** per project: *Suggest only* (default), *Create code I approve*,
   *Auto for safe patches*. Generated tests on by default.
9. **Spider UI** implementing the approved scroll mockup (`spider-scroll-story.html`,
   approved as-is) for the public site, plus v2 scenes (Connect, Control, Plans), and a plain
   **Work mode** Workbench behind login.
10. **Production readiness** of all of the above: tests, threat model update, migrations,
    Terraform, dashboards/alerts, runbooks, load and abuse tests.

## 3. Non-goals

- Building or integrating a real payment processor (placeholder only; see 6).
- Self-hosting any payment rails (YouPI-PG style gateways were considered and rejected: not
  production grade, regulatory exposure).
- A mobile app, a marketplace listing (AWS/GitHub Marketplace later), a public API for
  third-party resellers, SAML SSO beyond what the auth provider gives for free.
- Fixing SAST findings or non-dependency vulnerabilities (stays out of scope as today).
- Deploying to a live AWS account. Terraform is written and `validate`/`plan`ned only;
  applying needs the owner's explicit go-ahead, account, region and budget cap.

## 4. Anti-goals (failure even if it "works")

- A user gets more than 3 free billable uses in a month by any means (multiple accounts from
  one identity, racing requests, retries, refreshing, deleting and re-adding repos).
- A failed or unverifiable run consumes a use, or a verified PR does not.
- Any customer code, token, or secret ends up in logs, the audit log, the LLM prompt
  logs, or another tenant's view.
- The platform writes code to a customer repo without the project's mode allowing it.
- Generated tests are counted as baseline tests in the test-delta gate, or edit existing
  tests.
- Billing logic assumes a specific processor. Swapping the placeholder for Stripe or
  Razorpay must touch one adapter, no schema or quota code.

## 5. Decisions

Marked **[owner]** = the owner decided in conversation. **[my call]** = my default; the owner
has not seen it and may overrule it.

### 5.1 Identity and tenancy
- **[owner]** "Connect repo" only after login.
- **[my call]** Auth via an external OIDC provider; AWS target is Cognito (hosted UI,
  GitHub/Google federation); dev uses the existing `devidp.py`. The resource server code
  (`auth.py`) stays as is; add a `/auth` session layer for the browser (PKCE code flow,
  HttpOnly SameSite=Lax cookie, CSRF token on mutating calls).
- **[my call]** A user owns one personal organisation created at first login; they can
  create more and invite members (roles: owner, admin, member, viewer). **[owner: per person]
  Quota and plan belong to the person**, not the org, so creating more orgs does not multiply
  the free allowance. Free-tier abuse control: verified email +
  one free allowance per OAuth identity (GitHub numeric id) and per verified email
  (normalised: lower-case, plus-tags and Gmail dots stripped); disposable-domain blocklist;
  per-IP and per-account rate limits; repo size and job time/cost caps.
- Existing Postgres RLS tenant isolation is kept; new tables carry `tenant_id` and policies.

### 5.2 What is one "use" and how it is counted
- **[owner]** One use = **one PR created**, whatever the PR contains. Scans, suggestions
  and runs that end without a PR (`failed`, `unverifiable`, `needs_approval` before
  approval, `no_fix_available`) do not consume a use.
- Mechanics (ledger, not a counter): a `usage_events` table, append-only.
  1. `reserve` at job start: inserts a `reserved` row if
     `consumed + live_reservations < allowance` for the person's current period,
     inside one serialisable transaction with an advisory lock keyed on the person; else
     refuses with `quota_exhausted`.
  2. `consume` when the PR is opened (idempotent on `job_id`).
  3. `release` on any non-PR terminal state, on cancel, and by a reaper for reservations
     older than the max job time.
  A job id can appear in at most one terminal row (unique index). Period is the calendar
  month in UTC; no stored counter to reset, the query is "events with period = this month".
- Paid usage beyond the allowance uses the same ledger; the plan decides whether overage is
  blocked, allowed at a metered price, or needs prepaid credits.

### 5.3 Plans and entitlements
- **[owner]** Names Hatchling / Weaver / Warden / King, with a per-repo / per-seat /
  per-verified-fix price-basis toggle shown in the mockup.
- **[my call]** Plans are rows in a `plans` table (included uses, repo limit, seat limit,
  overage mode, features such as dedicated runner or SSO). Prices are **not hard-coded**;
  they are placeholders (`TBD`) until the owner picks them after measuring cost per fix.
  Hatchling: 3 uses/month. Unit cost per fix is unmeasured today (only a mock model has
  run); a cost-measurement task with the real model is in the plan before prices are set.
- Entitlement checks go through one function (`can(account, action)`) used by API, MCP
  and worker, so rules cannot drift.

### 5.4 Payment-gateway seam (the only placeholder)
- **[owner]** "Placeholder for the payment gateway alone."
- Interface `BillingProvider` (create customer, start checkout session, customer portal
  link, handle webhook event, report usage, cancel). Provider-neutral domain tables:
  `billing_customers`, `subscriptions`, `invoices` (mirror only), `billing_events`
  (webhook inbox, unique on provider event id for idempotency).
- Shipped providers: **`placeholder`** (in-memory/DB-backed fake that simulates checkout
  success/failure/cancel and webhook delivery, used in dev and in tests) and **none**
  (default in prod until chosen; paid upgrade buttons show "Payments not enabled yet" and
  nothing is chargeable). Real Stripe/Razorpay adapters are **out of scope** but the
  contract tests (a shared test suite any adapter must pass) are in scope.
- Webhook endpoint exists, verifies a signature through the provider adapter, is
  idempotent, replay-safe and rate limited. State machine for subscriptions
  (`trialing/active/past_due/canceled`) and grace behaviour on `past_due` is implemented
  and tested against the placeholder.
- **[my call]** Provider choice (Stripe vs Razorpay) deferred; AWS has no
  merchant payment processor. AWS Marketplace metering is a later enterprise channel and
  not designed here.

### 5.5 SCM connections
- **[owner]** Support GitHub, GitLab, Bitbucket and others; read code and open PRs.
- **[my call]** Adapter interface already in `scm/base.py`; add `gitlab.py`
  (merge requests), `bitbucket.py` (Cloud pull requests), `azuredevops.py`, and a
  `generic_git.py` (deploy key + push branch; PR opened by the customer's own CI/runner).
  Order: GitHub App first (replaces the personal token path), GitLab second, Bitbucket
  third, Azure DevOps fourth, generic last.
- Each connection stores only a pointer to a credential in the secret store (per-tenant KMS
  key in AWS), least-privilege scopes, repo allowlist chosen by the customer, and the
  existing `scm/guard.py` rules (no force-push, no default-branch writes, branch prefix,
  size limits) apply to every adapter. Webhooks verified per provider.
- Adapters are tested against recorded HTTP fixtures plus a contract suite; live provider
  tests run only on the owner's throwaway accounts and are opt-in.

### 5.6 Code-creation control and tests
- **[owner]** Suggestions plus a control to allow or deny code creation; generate lots of
  tests by default; the owner will harden the generated tests later.
- Modes per project, stored and audited: `suggest` (default), `create_with_approval`,
  `auto_safe` (only patch/minor bumps that pass all gates; never majors).
- Generated tests live in a separate labelled folder, are never edits to existing tests,
  are excluded from the baseline in the test-delta gate, and are reported separately in the
  evidence bundle. They are produced by the fixer agent but go through EditGate under an
  explicit, narrow "new files under the generated-tests path only" rule. **[my call]**
- Project setting `generate_tests` (default on).

### 5.7 UI
- **[owner]** The v1 scroll mockup is approved as-is; v2 adds Connect, Control, Plans.
- Public site: single-page scroll story with the spider (SVG), canvas web trail, scene
  reveals, reduced-motion support, mobile layout, no third-party trackers.
  **[my call]** Plain HTML/CSS/JS served by the API's static handler, no framework, so the
  mockup is the implementation baseline and bundle stays small. Authenticated app is a
  separate set of pages (Work mode default, Web mode toggle) built the same way, extending the
  existing Workbench. Accessibility: keyboard, contrast, reduced motion, screen-reader
  labels for spider scenes.
- Usage meter in the header: "2 of 3 free uses left, resets <date>".

### 5.8 Production readiness (applies to every part)
- Schema changes via Alembic migrations with up/down tests; RLS policies tested.
- Unit, contract, integration (real Postgres), concurrency tests for the quota ledger
  (race 50 parallel reservations against allowance 3: exactly 3 win), abuse tests, and
  end-to-end browser tests (Playwright) for the signed-out/signed-in/exhausted flows.
- Security: updated threat model (new surfaces: sessions, billing webhooks, SCM OAuth,
  invitations), CSRF, CSP, rate limits, audit log entries for plan, mode and
  connection changes, secrets never in repo.
- Observability: metrics for reservations, quota refusals, webhook failures; alerts; a
  runbook for stuck reservations, double-charge investigation, and provider outage.
- Terraform for Cognito, Secrets Manager/KMS, scheduled reaper, alarms; `validate` and
  `plan` only.
- Privacy/legal: terms, privacy policy and data-deletion flow are drafted as templates
  for the owner's lawyer; the platform does not claim legal sufficiency.

## 6. What only the owner can supply (not buildable by me)

AWS account, region and budget cap (to deploy); a registered GitHub App, GitLab and
Bitbucket OAuth apps; an auth provider tenant; a payment-provider account (later); a
domain; legal text approval; real model access (Anthropic key or Bedrock) to measure cost
per fix; price points.

## 7. Owner answers (2026-11-10)

1. **[owner]** A PR created counts as 1 use.
2. **[owner]** The allowance is **per person**.
3. **[owner]** At the limit the person can: pay, **send us a request** (an in-app "Request
   more uses" form that goes to an admin queue; an admin can grant extra uses, audited), or
   wait for the month to roll over. No other way past the limit.

Still my call: included uses, repo and seat limits for Weaver, Warden and King are
placeholders until the owner sets them; paid-plan overage (metered vs blocked) defaults to
metered.

## 7a. Builder-check resolutions (my calls unless marked)

- **Existing state (answered by reading the repo):** Alembic baseline exists
  (`0001_initial`, `0002_sync_runs`); `auth.py`, `devidp.py`, `scm/base.py`, `scm/guard.py`,
  queue/worker, RLS exist. The approved mockups are outside the repo (scratchpad) and are
  copied into the repo as the UI baseline in the first UI task.
- **Job lease:** worker lease is 300 s with heartbeat; max job wall-clock is set to 30
  minutes (configurable). The reservation reaper releases reservations whose job is
  terminal, or older than max job time plus 10 minutes, and never one whose lease is live.
- **Members and quota [owner: per person]:** each person has their own allowance and plan;
  a member's job draws on that member's own quota, never the org owner's. The org itself
  carries only membership, connections and projects. Billing for a paid plan belongs to the
  person who bought it.
- **PR consumed, then closed or reverted:** the use stays consumed. One PR per job; a job
  fixing several packages is one PR and one use. An admin can credit a use manually
  (audited), which is also how "Request more uses" grants are applied.
- **Identity de-duplication:** GitHub and Google identities with the same normalised
  verified email link to one account. Deleting an account keeps a salted hash of the
  identity and email in a minimal tombstone table (current-month usage only, purged after
  the month ends) so delete-and-resign-up does not reset the allowance. The privacy policy
  template discloses it.
- **auto_safe:** opens PRs only, never merges. It consumes a use like any other job. When
  quota is exhausted it pauses, records `quota_exhausted`, and notifies org admins (email
  and in-app); nothing fails silently. "Safe" = patch or minor bump, all five gates pass,
  no policy flag; anything else becomes `needs_approval`.
- **GitHub token path:** kept only for the dev/testbed profile behind an explicit flag;
  production profile refuses it. No migration of existing data is needed (no real tenants).

## 8. Left to the builder

File layout, table column details, library choices inside the stated constraints, test
fixtures, copy text, exact rate-limit numbers, ordering of tasks (SCM adapters after the
account and metering core).

## 9. Suggested build order

1. Accounts, sessions, orgs, roles. 2. Usage ledger + entitlements + concurrency tests.
3. Billing seam + placeholder provider + webhook inbox. 4. GitHub App connect flow, then
GitLab, Bitbucket, Azure DevOps, generic. 5. Project modes + generated-tests path.
6. Public spider site, then authenticated app and usage meter. 7. Terraform, dashboards,
runbooks, e2e/abuse tests. Each step lands tested before the next starts.
