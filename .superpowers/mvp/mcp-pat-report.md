# MCP personal access tokens (PATs)

PATs are the main way a user connects their own MCP client (Claude Desktop, Continue and similar) with a static
bearer token in the client's config. The Cognito/OAuth paths (1dc412a, 427975c, d9ee32e) are unchanged.

## What was built

- **Storage: migration `0009_mcp_tokens`**
  - Table `mcp_tokens` with columns id, account_id, tenant_id, token_hash, label, created_at, last_used_at and revoked_at.
    - `token_hash` holds the SHA-256 hex, is unique and is CHECK-shaped.
    - `label` is 1-64 characters.
  - FORCE RLS with an `account_self` policy, the same as `sessions`.
  - One SECURITY DEFINER function, `mcp_token_lookup(hash)`. It matches the hash by equality and returns ids only for an
    unrevoked token of a live account.
  - `AccountStore.delete_account` now also deletes the account's tokens.
- **`accounts/pats.py` (`PatStore`)**
  - Token format is `arpat_` + `secrets.token_urlsafe(32)`, which gives 256 bits.
  - The raw value is returned once at creation and never stored, logged or audited.
  - Lookup checks the shape with a regex, then hashes, then calls the definer function.
  - Create, list, revoke and touch run under the person's RLS scope.
  - Up to 25 active tokens per person. Creates are serialised with an advisory lock.
  - The `last_used_at` bump is throttled to once a minute.
- **Routes in `api/token_routes.py`, mounted when browser auth is configured**
  - `POST /v1/mcp-tokens` creates a token and returns 201 with the secret once.
  - `GET /v1/mcp-tokens` lists the person's tokens without any secret.
  - `DELETE /v1/mcp-tokens/{id}` revokes a token. It returns 204, is idempotent, and returns 404 for an id that is not
    the caller's.
  - All three need a browser session and CSRF. Any `Authorization` header, whether JWT or PAT, gets 401, so a bearer
    credential cannot mint a non-expiring one.
  - The tenant comes from the session principal: the personal organisation by default, or `x-tenant-id` if the person
    is a member there.
  - Create and revoke are audited with the id and label only.
- **MCP server (`authenticate`)**
  - A bearer that starts with `arpat_` goes to `resolve_pat` and never reaches JWT validation.
  - The live role comes from `SessionStore.principal(account, tenant)`, so a non-member gets 403.
  - The principal's scopes are the MCP tool scopes whose `role` is in `ROLE_SCOPES[live role]`, with `source="pat"`.
  - The touch is best effort and wrapped in try/except.
  - An unknown, revoked or malformed token returns 401 and counts toward the IP auth-failure lockout.
  - Non-PAT bearers take the existing JWT paths, which are unchanged.
- **UI:** a new "MCP access tokens" section on the dashboard.
  - A create form shows the secret once in a "Copy this token now" box.
  - A table lists each token's label, created date, last used, status and a Revoke button.
  - It uses the existing `h()` helper, so there is no innerHTML and no new framework or build step.
- **Doc:** `remediation-framework/docs/mcp-client-setup.md` now leads with a "Personal access token" section: how to
  generate one and a generic `"headers": {"Authorization": "Bearer arpat_..."}` config. The JWT section follows it.

## Tests (`tests/test_mcp_pat.py`, 23)

- **Issuance:** the secret is returned once and only its hash is stored, and the session and CSRF are required.
- **Refused callers:** a JWT or a PAT cannot mint or list tokens.
- **Input limits:** bad labels are refused and the active-token cap holds.
- **End to end:** initialize, tools/list, advisories_search, repos_affected, fix_submit (metered), worker drain, then
  job_status.
- **Rejected tokens:**
  - A revoked token gets 401.
  - Five malformed or unknown `arpat_` values get 401 and never call `TokenValidator.validate`.
  - A deleted account's token gets 401.
- **Isolation:** A's token gets `not_found` on every B resource, and nobody is charged. A cannot pin a token to B's
  organisation (403).
- **Ownership:** only the owner can list or revoke, both at the route and under RLS.
- **Live role:** the admin to viewer to member to admin changes alter tools/list and refusals on the same token.
  Removal from the organisation gives 403.
- **`last_used_at`:** NULL is set on first use, then throttled, then bumped again after backdating. A failing touch
  still returns 200.
- **No leak:** the secret appears in no caplog record (DEBUG), no `audit_log` row (owner connection, all columns) and
  no `mcp_tokens` row.
- **JWT paths:** a JWT never calls `PatStore.lookup`.
- **Dashboard:** the section is served.

Full suite: 1442 passed (includes the existing devidp, OIDC and Cognito MCP tests and the migration down/up tests). ruff clean, bandit -ll clean.

## Concerns / follow-ups

- PATs never expire. This is deliberate, the GitHub-classic style, but an optional `expires_at` would be cheap to add
  later.
- The paused DynamoDB store has no PAT port. Add one when Phase 2 resumes.
- A tenant id that is a foreign key with `ON DELETE CASCADE` means deleting an organisation silently removes the
  tokens pinned to it. That is intended.
