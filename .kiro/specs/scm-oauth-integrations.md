# Spec: SCM OAuth Integrations — GitLab, Bitbucket, and Private Repo Clone

> Written on 4 December 2026, after these features were built, to document them. It was not the plan they were built from.

## Overview

This spec covers three tightly related workstreams:

1. **"Continue with GitLab"** — OAuth 2.0 + PKCE authorization-code flow for gitlab.com, allowing one-click project listing, connection, and scaffolded project creation.
2. **"Continue with Bitbucket Cloud"** — OAuth 2.0 (no PKCE; state-protected code flow) for Bitbucket, same surface as GitLab.
3. **Shared OAuth token infrastructure** — `oauth_tokens.py` base class used by both providers; 2-hour access-token lifecycle with transparent refresh, single-use refresh-token safety, and token-copy rotation.
4. **Private repository clone support (Phase 1)** — Feature-flagged (`ARACHNE_PRIVATE_REPOS=1`, default off) clone-with-token seam for scans and fix jobs.

All three SCM flows mirror the existing `github_link.py` pattern and share the `scm/probe.py` visibility detection + hardened git layer.

---

## Requirements

### R1 — GitLab OAuth PKCE flow

- Authorize URL: `https://gitlab.com/oauth/authorize` with `scope=api read_user`, `code_challenge` (S256), `state`.
- Token exchange: `POST https://gitlab.com/oauth/token` — server-side, never client-side.
- GitLab access tokens expire after 2 hours; `{token, refresh, exp, login, expired}` stored write-only in Secrets Manager under `remediation/tenants/<t>/scm/gitlab-oauth-<sha256[:24] of account_id>`.
- `GitLabUser` client: strict endpoint allowlist — `GET /user`, `GET /projects`, `GET /namespaces`, `GET /projects/{id}`, `GET /projects/{id}/repository/branches/{branch}`, `POST /projects`, `POST /projects/{id}/repository/commits`.
- Writes restricted to the single project created in the same request (`write_project` guard).
- `force` field never sent; `create`/`update` actions only in commits API.
- `connect_repos()` connects up to 20 projects per call; private projects store the access token as the connection's own secret.
- `publish()` creates a project and writes all scaffold files as one atomic commit via the commits API.
- Revoke on disconnect: `POST https://gitlab.com/oauth/revoke` for access token then refresh token (best effort).

### R2 — Bitbucket Cloud OAuth flow

- OAuth 2.0 authorization-code flow; no PKCE; state-based CSRF protection.
- Token exchange: HTTP Basic auth (`client_id:client_secret`); no `redirect_uri` in exchange body (Bitbucket documented behaviour).
- Access tokens expire; refresh using `grant_type=refresh_token`.
- `BitbucketUser` subclasses `ExpiringLinkClient` from `oauth_tokens.py`.
- Workspace listing via `GET /user/workspaces` (paginated with `next` link, max 5 pages, strict `api.bitbucket.org` host check before following).
- Workspace slug validation: `[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?`, no `..`.
- `connect_repos()` and `publish()` matching GitLab surface.
- No revoke endpoint (Bitbucket has none); link is deleted locally only.
- Requires Bitbucket OAuth consumer with "Repositories: Admin" permission.

### R3 — Shared OAuth token infrastructure (`oauth_tokens.py`)

- `ExpiringLinkClient` abstract base: `refresh_if_due(margin)`, `_refresh()` with `_REFRESH_LOCK`, `_mark_expired()`, `_call(send)` with 401-retry.
- Refresh margin: 90 seconds before expiry.
- Single-use refresh token safety: on `_refresh()`, `reload()` checks if another instance already rotated; adopts the new pair if so.
- `mark_expired` + `save()` when provider refuses refresh (not on transient errors).
- `token_ok()` validator: 8–4096 chars, ASCII, no whitespace.
- Generic helpers: `load_config()`, `link_secret_name()`, `save_link()`, `read_link()`, `delete_link()`, `rotate_token_copies()`.
- `rotate_token_copies()`: when a token is refreshed, propagates the new token to every private connection that holds a copy of the old one.

### R4 — Private repository clone support (Phase 1)

- Feature flag: `ARACHNE_PRIVATE_REPOS=1` env var (default off); `private_repos_enabled()` reads it.
- When flag is off: private repos refuse with `PrivateRepoUnsupported` (code `private_repo_unsupported`).
- When flag is on, typed refusals: `PrivateNeedsToken` (no stored token, code `private_needs_token`), `ScmReauthRequired` (refresh refused, code `scm_reauth`), `CloneCredentialUnavailable` (transient store error, retried).
- `clone_credentials.py`: `DefaultCloneCredentials` reads the connection's Secrets Manager token at clone time (never cached).
- `Service.clone_credentials` seam: replaceable with job-scoped or GitHub App installation-token provider without touching clone logic.
- `scm/probe.py`: `clone_auth_env()` constructs `GIT_CONFIG_COUNT/KEY/VALUE` env for `Authorization: Basic base64(user:token)` scoped to `http.https://<host>/.extraheader` — token never in argv, URL, or config file.
- `CLONE_USERS` mapping: `github → x-access-token`, `gitlab → oauth2`, `bitbucket → x-token-auth`.
- `redact()` strips token and all base64 header forms from git stderr before logging or raising.
- API returns 409 with `{error: code, detail}` for all typed clone refusals.
- API Lambda ephemeral storage raised to 4 GB for repo clone workspace.

### R5 — Visibility detection (shared `scm/probe.py`)

- GitHub: `GET https://api.github.com/repos/{o}/{r}` — `private` field; 404 → private.
- GitLab: `GET https://{host}/api/v4/projects/{url-encoded}` — `visibility`; 404 → private.
- Bitbucket: `GET https://api.bitbucket.org/2.0/repositories/{w}/{r}` — `is_private`; 403/404 → private.
- Azure DevOps / Any Git: anonymous `git ls-remote`; success = public; auth prompt = private.
- Network trouble (timeout, 429, 5xx) → `unknown`, never a guess.
- Hardened git: `protocol.allow=never`, `protocol.https.allow=always`, `http.followRedirects=false`, no credential helper, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, DNS pin via `http.curloptResolve`.

---

## Completed tasks

- [x] `gitlab_link.py`: full GitLab OAuth PKCE client — `GitLabUser`, token lifecycle, `load_config()`, `save_link()`, `read_link()`, `delete_link()`, `rotate_token_copies()`
- [x] `gitlab_link.py`: endpoint allowlist — GET and POST patterns with regex; `force` guard; commit action validation
- [x] `gitlab_link.py`: `connect_repos()` — up to 20 projects, private token stored, `Denied` and `ConnectError` mapped
- [x] `gitlab_link.py`: `list_repos()` — paginated, server-side search, `_safe_project()` field allowlist
- [x] `gitlab_link.py`: `publish()` — project creation + atomic commit via GitLab commits API; `write_project` guard
- [x] `gitlab_link.py`: `revoke_grant()` — best-effort revoke of access and refresh tokens
- [x] `gitlab_link.py`: `valid_path()` — 2–8 segment group/project path validation
- [x] `api/gitlab_routes.py`: FastAPI routes for GitLab OAuth authorize, callback, status, disconnect, list repos, connect repos, create project
- [x] `scm/gitlab.py`: Bearer auth fix in GitLab SCM adapter
- [x] `gitlab_link.py`: refresh race fix — `reload()` + `_REFRESH_LOCK` to safely adopt already-rotated pair
- [x] `gitlab_link.py`: `rotate_token_copies()` heals private connection token copies on refresh
- [x] `test_gitlab_link.py`: Bearer auth, refresh-race, reconnect heal, endpoint allowlist, token lifecycle
- [x] `oauth_tokens.py`: `ExpiringLinkClient` abstract base class with full token lifecycle
- [x] `oauth_tokens.py`: `load_config()`, `link_secret_name()`, `save_link()`, `read_link()`, `delete_link()`, `rotate_token_copies()`, `token_ok()`
- [x] `bitbucket_link.py`: full Bitbucket OAuth client — `BitbucketUser` subclassing `ExpiringLinkClient`
- [x] `bitbucket_link.py`: no PKCE; HTTP Basic auth for token exchange; no `redirect_uri` in exchange body
- [x] `bitbucket_link.py`: `workspaces()` — paginated with `next` link, 5 pages max, strict host check
- [x] `bitbucket_link.py`: `valid_workspace()` slug validation
- [x] `bitbucket_link.py`: `connect_repos()` and `publish()` — workspace-aware
- [x] `api/bitbucket_routes.py`: FastAPI routes for Bitbucket OAuth flow
- [x] `bitbucket_link.py`: `/user/workspaces` endpoint fix (old `/workspaces` removed by Bitbucket)
- [x] `bitbucket_link.py`: token-pair refusal reason logging; longer-token acceptance
- [x] `test_bitbucket_link.py`: workspace validation, token-pair refusal log, endpoint fix, follow-up fixes
- [x] `clone_credentials.py`: `DefaultCloneCredentials` — per-connection token from Secrets Manager, never cached
- [x] `clone_credentials.py`: `default_provider()` factory; pluggable `Service.clone_credentials` seam
- [x] `oauth_tokens.py`: `clone_auth_env()` — GIT_CONFIG env vars for Basic auth, token never in argv
- [x] `service.py`: `PrivateRepoUnsupported`, `PrivateNeedsToken`, `ScmReauthRequired`, `CloneCredentialUnavailable` exception hierarchy
- [x] `service.py`: `private_repos_enabled()` reads `ARACHNE_PRIVATE_REPOS` env var
- [x] `scm/probe.py`: `clone_auth_env()` with `CLONE_USERS` mapping and `redact()` for git stderr
- [x] `api/app.py`: 409 responses for all typed clone refusals with `{error: code, detail}` shape
- [x] `infra/mvp/lambda.tf`: API Lambda ephemeral storage raised to 4 GB
- [x] `test_private_clone.py`: typed-refusal cases, flag-off fallback, token-redaction in stderr

## Roadmap (not in this submission)

- [ ] GitHub App installation token provider for `Service.clone_credentials` (replaces PAT for org repos)
- [ ] Self-hosted GitLab (needs its own OAuth application; currently gitlab.com only)
- [ ] Azure DevOps OAuth connect (currently manual-token only)
- [ ] Bitbucket Data Center / Server support
- [ ] Private repos phases 2+3: job-scoped one-secret credentials for CodeBuild fix jobs; sign-in renewal before clones
