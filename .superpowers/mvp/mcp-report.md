# MVP: authenticated MCP server

Branch `feature/accounts-billing-scm-ui`. Code: `remediation-framework/src/remediation/mcp/server.py`. Tests:
`remediation-framework/tests/test_mcp_server.py`. User doc: `remediation-framework/docs/mcp-client-setup.md`.

## What is real

- **Auth gate on every request** (`initialize`, `ping`, `tools/list`, `tools/call`). The bearer is checked by the
  existing `TokenValidator` (signature via JWKS, issuer, `exp`, `aud` = MCP resource, alg allowlist). The token must
  then carry `account_id`, or it gets 401. The account must be a live member of the token's `tenant_id`, or it gets
  403. This reuses `SessionStore.principal`, which is the same membership-to-`ROLE_SCOPES` mapping the web sessions use.
- **Two-layer authorisation:** the token needs the tool's MCP scope, and the person's org role must allow the action
  (`jobs:submit` / `pr:open`). A viewer's token with `mcp:fix.submit` is refused, as spec 5.4 requires. `tools/list`
  is filtered by both checks.
- **Tools** (names follow spec section 6.2):
  - **Read tools:** `advisories_latest` (cursor over the local DB by `(modified, id)`), `advisories_search` (by
    id/alias, or ecosystem+package with optional version), `advisory_explain` (deterministic template plus this
    project's recorded findings) and `repos_affected` (calls `Service.find_affected` per connected project, at most 5
    projects per call, paged, with per-project failures isolated).
  - **Kept:** `propose_version`, `job_status`.
  - **Action tools:** `fix_submit` and `pr_open`.
  - **Removed:** the old `find_affected` / `run_evidence` / `open_pr` names. Tests were updated.
- **Metering:** `fix_submit` and `pr_open` call the same `Service.submit` / `Service.open_pr` as the web API, so
  `Entitlements.can` and the ledger apply unchanged: reserve on submit, consume once when the PR exists, 3 free uses
  a month. A refusal is a tool result with `isError` and the web 402 body. `refusal_body()` is now the single builder
  for both surfaces, and a test asserts the two bodies are equal. The project is checked before any reservation, so a
  foreign or unknown id gives `not_found` and charges nothing.
- **Isolation:** every query runs under the token tenant's RLS scope. Client ids that are not UUIDs give `not_found`
  without reaching SQL.
- **Rate limits:** the existing `api.auth_routes.RateLimiter` token bucket, keyed per person (all of one person's
  tokens share a bucket). The limits are 60 requests a minute overall and 10 action calls an hour. Both limiters can be
  injected.
- Every call is audited (`mcp.call` / `mcp.denied`) with the `account_id`.
- `VulnStore` gained `get(id|alias)`, `by_package()` and `feed()`. `Advisory` gained `modified` and `references`.

## TODO / not done (MVP)

- **Token issuance:** no self-serve way exists for a user to get an MCP token. The server needs an IdP access token
  with `aud=MCP_AUDIENCE`, `tenant_id` and `account_id`. Today only the dev IdP mints those. In production this needs
  either the IdP to add the account claim (phase 2 Cognito pre-token trigger) or a personal-access-token feature in the
  web app. This is the main gap before a real user can connect.
- The rate limiter is in-memory and per-process, so multiple replicas each get their own bucket. Phase 2 can use the
  store's `rate_limits` items.
- `org_id` argument (acting in a non-token tenant) is not supported: the token's tenant is the scope.
- `advisory_explain` has no LLM narrative yet (`generated_by: "template"`).
- `repos_affected` scans live (checkout per project), so it is slow for big orgs. Serving from the `findings` table
  is a follow-up.
- `approval_decide` over MCP is not built (spec Q3). Approvals stay in the web UI by design.
- AgentCore Gateway, interceptor and `_ctx` signing are phase 2 and were not attempted.
- **MCP service is not deployed:** `infra-report.md` says only api and worker were deployed. Wiring
  `remediation.bootstrap:mcp_app` into the stack is still needed (compose already runs it). No infra file references
  the old scope names, so the rename breaks nothing deployed.
- No real MCP client (Claude etc.) has been connected yet. Coverage is at the JSON-RPC level via TestClient.
- `advisories_latest` order: 45 of the 56 KB advisories carry `modified`; the rest sort first (oldest).

## Tests

- **Full suite** (`pytest remediation-framework/tests -q`): **1374 passed, 0 failed**. The baseline was 1265+. The run
  was on the shared working tree, so it includes other agents' uncommitted changes.
  Mid-run, `test_ui_has_stale_data_banner` failed briefly while another agent replaced `ui.html`; it passes in the
  final run.
- **`test_mcp_server.py`, 25 tests** (plus a follow-up check that non-object `params` and batches return 400):
  - **Auth:** 10 bad-token cases return 401 (missing, non-bearer, garbage, expired, Workbench audience, wrong issuer,
    attacker key, alg none, no account claim, malformed account). Non-member and nonexistent tenants return 403.
    A deleted account's token stops working.
  - **Scope and role:** scope-filtered `tools/list`, and a viewer cannot submit.
  - **Read tools on seeded data:** latest with cursor paging, search by id/alias/package+version, explain with
    project findings, `repos_affected` paging with a failing project isolated, and `propose_version`.
  - **Metering:** 3 submits then `quota_exhausted` with a body equal to the web 402, an idempotent retry that does
    not reserve, and an audit trail. `pr_open` gives `not_approved` until approval, then consumes exactly 1 use
    across 2 calls. A frozen org is refused with no reservation.
  - **Isolation:** A's token against B's project and job ids on all 6 id-taking tools gives `not_found`. Neither
    usage changes, and B's jobs and approval are unchanged.
  - **Rate limiting:** two tokens of one person share a bucket; `tools/list` returns 429 with `Retry-After`; another
    person is unaffected; the bucket refills; the action bucket refuses without reserving.
- **Updated tests:** MCP tests in `test_api_mcp_e2e.py` were removed. They used account-less tenants, which the new
  gate rejects; `test_mcp_server.py` now covers them. The MCP test in `test_metering_flow.py` was renamed to
  `fix_submit`.
- **Lint and security:** `ruff check remediation-framework/src` passes. `bandit -q -r remediation-framework/src -ll`
  is clean.

## Fix round (security review, single pass)

- **Event loop:** `/mcp` now only does the IP check and capped body read on the loop. Auth (JWT/JWKS, membership
  lookup) and tool dispatch run via `starlette.concurrency.run_in_threadpool`. Test
  `test_a_slow_tool_call_does_not_block_other_requests` blocks `find_affected` in one request and requires a
  concurrent `ping` on the same loop to succeed. Calling `handle` inline makes the test fail.
- **Pre-auth IP limit:** reuses `auth_routes.RateLimiter` and `_client_ip` (`request.client.host`, so uvicorn needs
  `--proxy-headers` behind a trusted proxy). The default is 120 requests a minute per IP, checked before any token
  work, and 30 auth failures in 5 minutes lock the IP for that window. The limiter can be injected (`ip_limiter=`).
  A test asserts that bad tokens stop reaching `validate()` once the IP is locked.
- **Body cap:** `MCP_MAX_BODY_BYTES` defaults to 256 KiB and can also be set with `max_body=`. Content-Length is
  checked, then the streamed byte count. Oversized bodies get 413 before parsing or auth.
- **Audit after validation:** `_check_args` (types, maxLength 4096 default, no unknown keys) runs before the
  `mcp.call` audit row. Invalid calls are not persisted.
- **Idempotency vs authorisation:** `Service.submit` calls `require()` before the idempotency lookup. Only a quota
  refusal falls back to returning an existing job, so retries still work at the quota limit. A frozen org or a
  non-member gets the refusal, not the job id. This applies to both the web API and MCP.

## Process note

The first commit picked up another agent's already-staged web-UI files. I soft-reset it and recommitted only the MCP
paths with `git commit -- <paths>`. The other agent's staging is intact.

## Cognito / plain OIDC tokens (sub + email, no account_id / tenant_id claims)

- **Path:** the validator still checks signature, issuer, `aud` and expiry first. After that, a token that has
  neither `account_id` nor `tenant_id` is resolved with the web login's own `AccountStore.sign_in(issuer, sub, email,
  email_verified(claims), name)`. The provider is the issuer, the same one `BrowserAuth` uses, so it hits the same
  identity row. Its tenant is the personal org via `SessionStore.principal(account_id, None)`, which is the browser
  session default. Membership, role scopes, token scopes, metering, rate limits and RLS are unchanged from that point.
- **Unchanged:** tokens that carry the claims behave exactly as before. A token with only one of the two claims is
  still refused (401 or 403). `TokenValidator(require_tenant=False)` is opt-in and only `mcp_app` sets it. The API
  validator and the OIDC client stay strict. Resolution is off when no `AccountStore` is passed (unmetered dev).
- **Tests (`test_mcp_oidc_resolution.py`, 12):**
  - wrong issuer, attacker key, web-client audience and expired tokens get 401, `sign_in` is never called and no
    account is created
  - an unverified email cannot create an account or link to an existing one
  - the first call self-signs-up into an owner of a personal org, and a repeat call with the same sub reuses that
    account
  - a web-first account is linked by verified email and sees its own projects
  - quota, cross-account `not_found`, token scopes, and a rate-limit bucket shared with claim tokens
- **Open gap (infra, not code):** a real Cognito token still cannot reach this path.
  - The ID token's `aud` is the web client id, not `MCP_AUDIENCE`, and it has no `scope`, so it would get no tools.
  - The access token has no `aud` and no `email`.
  - Making it work needs Cognito to issue an MCP-audience token that carries `email` and `mcp:*` scopes, for example
    a resource server plus an access-token customisation. Relaxing the audience check or granting scopes implicitly
    was deliberately not done.

## Cognito access tokens (no aud, no email): resource-server scope + UserInfo

- **Validator:** `TokenValidator(audience_scope=..., audience_scope_grants=...)`, set only by `mcp_app` from
  `MCP_RESOURCE_SCOPE`. Signature, alg allowlist, issuer, expiry and sub are checked first, as before. If the token
  has `aud`, it must match `MCP_AUDIENCE` exactly, and a wrong `aud` never falls back to the scope path. If there is
  no `aud`, `scope` must contain the configured scope, otherwise 401. When unset, behaviour is identical to before,
  and the API validator is untouched.
- **Scope grant (deliberate change from the note above):** the Cognito scope `<MCP_AUDIENCE>/invoke` grants the four
  `mcp:*` tool scopes. Org role still gates actions, so a viewer gets no `fix_submit`/`pr_open`. Without this grant a
  Cognito token would authenticate but see zero tools.
- **UserInfo:** a token with `sub` but no `email` gets its email from `OIDC_USERINFO_URL` (the Cognito hosted-UI
  domain `/oauth2/userInfo`) using the same bearer. The fetcher is injectable (`create_app(userinfo=...)`); the
  default is `http_userinfo`, an httpx GET with a 5s timeout and no redirects. It fails closed with 401 on a network
  error, non-200, non-JSON or non-dict response, a missing or blank email, a `sub` mismatch, an unverified or unknown
  `email_verified`, or no fetcher configured. Nothing is stored or cached.
- **Tests (`test_mcp_cognito_access_token.py`, 26):**
  - (a) resolves via UserInfo, links by email and runs tools/metering
  - (b) wrong issuer, attacker key, expired and alg=none all give 401, as does wrong aud with the right scope
  - (c) six missing or near-miss scopes are rejected
  - (d) eleven UserInfo failure shapes give 401
  - (e) literal-aud and email-in-token paths work on the same server
