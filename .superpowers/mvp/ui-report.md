# MVP web UI — report

## Scope note: shared worktree
This worktree (`arachne-build`) was being edited concurrently by another session (MCP server
rework, store/vulndb/billing-store changes, `cli.py`, `entitlements.py`, new `test_mcp_server.py`
/ `test_store_billing.py`). I staged and am reporting on **only my own changes** (verified via
`git diff --cached --stat`); their WIP is left untouched in the working tree for them to commit.

## Files created
- `remediation-framework/src/remediation/api/web/public/index.html` — public marketing/scroll
  page (hero, "how it works" 4-step scene, pricing teaser for all 4 plans, CTAs to `/auth/login`).
- `remediation-framework/src/remediation/api/web/app/index.html` — signed-in "Work mode" app
  shell: dashboard (connected repos, recent findings, recent jobs/PRs, usage meter), connect-repo
  form, per-project findings + "Fix this", job-status view with approve/reject and open-PR
  actions, PR-created confirmation, and the 402 upgrade/request-more/wait panel.
- `remediation-framework/src/remediation/api/web/static/app.css` — the one shared stylesheet
  (dark/light, mobile-usable, CSS/SVG spider-and-web motif, each instance marked
  `<!-- PLACEHOLDER: swap for real media when available -->`).
- `remediation-framework/tests/test_web_ui.py` — new tests (below).

## Files modified
- `remediation-framework/src/remediation/api/app.py`: `/` now serves the public page (was the old
  67-line bearer-token `ui.html`, deleted); added `/app` (session-gated via
  `browser_auth.session()`, 302 to `/auth/login` if no valid session; ungated when no
  `browser_auth` is configured) and `/static/app.css`.
- `remediation-framework/src/remediation/api/billing_routes.py`: checkout/portal return URLs now
  point at `/app/` instead of `/` (post-checkout should land signed-in users back in the app, not
  the marketing page) — a real bug this build surfaced, not just UI wiring.
- `remediation-framework/tests/test_api_mcp_e2e.py`: two one-line updates for the `/` -> `/app`
  split (`"FDE Workbench"` -> `"Arachne"` on `/`; the stale-data-banner check moved to `/app`,
  where it's operationally meaningful). Applied as an isolated `git apply --cached` patch so the
  other session's unrelated edits to this same file are not swept into this commit.

## Routes: none added
Every route the task listed already existed and already called the right `Service` method:
`POST /api/projects` (connect-repo -> `check_add_project`+`add_project`), `POST
/api/projects/{pid}/scan` (list-findings for a project -> `find_affected`), `GET /api/findings`
(tenant-wide list, filtered client-side by `project_id` for the per-project view), `POST
/api/jobs` (submit-fix -> `submit`), `GET /api/jobs/{jid}` (job-status), `POST
/api/approvals/{jid}/{kind}` and `POST /api/jobs/{jid}/open-pr` (open-pr -> `decide`/`open_pr`),
`GET /v1/usage` (usage-status). No `Service` changes. Session auth reuses `__Host-sid` +
`x-csrf-token` exactly as in `accounts/sessions.py` / `auth_routes.py` — no new auth scheme.

## Known TODOs / not real
- **Recent PRs on the dashboard** are populated only from an in-memory `prCache` for the current
  browser tab (set right after a successful "Open PR" call). There is no persisted PR-history
  query (`open_pr` only audits the event, it doesn't write the URL back onto the job). Noted in
  code with a `TODO` comment; a real fix needs either a job-result update or a small
  `audit_log`-backed query — deliberately left out to avoid scope creep.
- Org/tenant switcher is out of scope for this MVP pass; the app always operates in the caller's
  personal tenant (matches existing default-tenant behavior with no `x-tenant-id` header).
- The spider/web motif is placeholder inline SVG/CSS only, marked for swap-out.

## Tests
New: `test_web_ui.py` — public page serves unauthenticated; `/app` without a session redirects to
`/auth/login`; login redirects to `/app` and the shell loads; an authenticated user scans a
connected repo, sees findings, submits a fix, the worker drains it with `MockLLM`+`LocalSCM` (no
real LLM/SCM call) to `verified`, and opens a PR; submitting a 4th job past the 3-use allowance
returns 402 `quota_exhausted` with `["upgrade","request_more","wait"]`, and the corresponding
upgrade (409 `payments_not_enabled`, no real provider) and request-more (201 pending) calls behave
as the UI's modal expects.

Updated 2 assertions in `test_api_mcp_e2e.py` (see above) to match the intentional `/` vs `/app`
split; no other existing test was touched.

## Results
- New tests: 6/6 passing (`test_web_ui.py`).
- `ruff check remediation-framework/src`: clean.
- `bandit -q -r remediation-framework/src -ll`: clean (no findings at medium+ severity).
- Full suite (`../vuln-remediation-platform/.venv/bin/python -m pytest remediation-framework/tests -q`):
  **1374 passed, 0 failed** (baseline was 1265+; the increase includes the other session's new
  test files as well as mine — no regressions from this change).
