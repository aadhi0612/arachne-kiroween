# Arachne — Worktree Task History

Tasks extracted from the 6 Claude worktrees in `.claude/worktrees/`. All items are completed and committed on the `feature/accounts-billing-scm-ui` branch. Tasks are ordered by commit chain (agent-ae0e91dc is the most recent).

---

## GitLab OAuth Integration (agent-a963f64a)

### "Continue with GitLab" — initial OAuth PKCE flow

- [x] `gitlab_link.py`: `load_config()` — reads `GITLAB_OAUTH_CLIENT_ID_SECRET_NAME` / `..._CLIENT_SECRET_SECRET_NAME` from Secrets Manager; returns None when feature is off or placeholder secrets are present
- [x] `gitlab_link.py`: `link_secret_name()` — per-person-per-org secret path using SHA-256 of account_id (charset-safe)
- [x] `gitlab_link.py`: `save_link()`, `read_link()`, `delete_link()` — write-only token storage; token never returned in response/log/audit/URL
- [x] `gitlab_link.py`: `link_from_token()` — validates GitLab token response; raises `GitLabError` on unusable pair; TTL clamped 60s–30d, defaults to 7200s
- [x] `gitlab_link.py`: `GitLabUser.__init__()` — holds link, cfg, http client, write_project guard, save/reload/on_rotate callables
- [x] `gitlab_link.py`: `GitLabUser.request()` — strict endpoint allowlist (GET + POST patterns with compiled regexes); `force` guard; commit action validation (create/update only)
- [x] `gitlab_link.py`: `GitLabUser._fresh()` / `_mark_expired()` — pre-call refresh when < 90s remain; mark-expired on provider refusal
- [x] `gitlab_link.py`: `valid_path()` — 2–8 segment group/project path validation (each segment `[A-Za-z0-9._-]{1,100}`)
- [x] `gitlab_link.py`: `check_repo_name()` — GitHub strict name rule re-raised as `GitLabError`
- [x] `gitlab_link.py`: `user()` — `GET /user` with username regex validation
- [x] `gitlab_link.py`: `namespaces()` — `GET /namespaces` for group lookup in `publish()`
- [x] `gitlab_link.py`: `list_repos()` — `GET /projects?membership=true`, paginated, server-side search, `_safe_project()` field allowlist
- [x] `gitlab_link.py`: `connect_repos()` — up to 20 projects, private token stored, `Denied`/`ConnectError`/`NotFound` mapped to per-project error rows
- [x] `gitlab_link.py`: `publish()` — creates project with `initialize_with_readme`, then all scaffold files as one atomic commit via `/repository/commits`; `write_project` guard restricts POSTs to that one project id
- [x] `gitlab_link.py`: `revoke_grant()` — best-effort revoke of access then refresh token at `https://gitlab.com/oauth/revoke`
- [x] `gitlab_link.py`: `exchange_code()` — server-side authorization-code → token-pair; never echoes GitLab response body
- [x] `api/gitlab_routes.py`: `/auth/gitlab`, `/auth/gitlab/callback`, `/auth/gitlab/status`, `/auth/gitlab/disconnect`, `/v1/scm/gitlab/repos`, `/v1/scm/gitlab/connect`, `/v1/scm/gitlab/create`
- [x] `scm/gitlab.py`: Bearer auth fix in GitLab SCM adapter (`Authorization: Bearer <token>`)

### GitLab follow-up fixes (HEAD commit `0a4ed31`)

- [x] `gitlab_link.py`: refresh race condition fix — `reload()` inside `_REFRESH_LOCK` before retrying; adopts already-rotated pair from another concurrent request
- [x] `gitlab_link.py`: `rotate_token_copies()` — on token refresh, propagates new token to every private connection holding a copy of the old one
- [x] `api/gitlab_routes.py`: refresh race plumbed through `on_rotate` callback to `rotate_token_copies()`
- [x] `docs/troubleshooting/index.html`: GitLab reconnect instructions
- [x] `test_gitlab_link.py`: Bearer auth, refresh-race adoption, copy rotation, endpoint allowlist, token lifecycle, disconnect

---

## Bitbucket Cloud OAuth Integration (agent-a752b4d8)

### "Continue with Bitbucket" — initial OAuth flow

- [x] `bitbucket_link.py`: OAuth 2.0 authorization-code flow (no PKCE); state-based CSRF protection
- [x] `bitbucket_link.py`: token exchange via HTTP Basic auth (`client_id:client_secret`); no `redirect_uri` in exchange body
- [x] `bitbucket_link.py`: `BitbucketUser` subclassing `oauth_tokens.ExpiringLinkClient`; `_refresh_request()` and `_link_from_token()` overrides
- [x] `bitbucket_link.py`: `workspaces()` — paginated with `next` link, max 5 pages, strict `api.bitbucket.org` host check before following any `next` URL
- [x] `bitbucket_link.py`: `list_repos()` — workspace-scoped, paginated
- [x] `bitbucket_link.py`: `connect_repos()` — workspace-aware, `Denied`/`ConnectError` mapped
- [x] `bitbucket_link.py`: `publish()` — `POST /repositories/{workspace}/{repo}` to create; `POST /src` multipart to write scaffold files
- [x] `api/bitbucket_routes.py`: `/auth/bitbucket`, `/auth/bitbucket/callback`, `/auth/bitbucket/status`, `/auth/bitbucket/disconnect`, `/v1/scm/bitbucket/workspaces`, `/v1/scm/bitbucket/repos`, `/v1/scm/bitbucket/connect`, `/v1/scm/bitbucket/create`

### Bitbucket follow-up fixes (HEAD commit `ed657e1`)

- [x] `bitbucket_link.py`: `valid_workspace()` — slug regex `[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?`, rejects `..`
- [x] `bitbucket_link.py`: `/user/workspaces` endpoint fix (old `/workspaces` removed by Bitbucket)
- [x] `bitbucket_link.py`: token-pair refusal reason logged before raising
- [x] `bitbucket_link.py`: accept longer tokens (Bitbucket tokens can exceed 1024 chars)
- [x] `api/bitbucket_routes.py`: workspace validation applied to connect and create routes
- [x] `docs/security.md`: Bitbucket OAuth consumer "Repositories: Admin" permission requirement documented
- [x] `docs/concepts/index.html`: Bitbucket connection prerequisites
- [x] `docs/quickstart/index.html`: Bitbucket connect walkthrough
- [x] `docs/troubleshooting/index.html`: Bitbucket workspace and token-pair troubleshooting
- [x] `test_bitbucket_link.py`: workspace validation, endpoint fix, token-pair refusal log, longer-token acceptance, follow-up fixes

---

## Shared OAuth Infrastructure and Private Repo Clone (agent-a8ec957)

### Shared `oauth_tokens.py` base class

- [x] `oauth_tokens.py`: `ExpiringLinkClient` abstract base — `refresh_if_due(margin)`, `_refresh()` with `_REFRESH_LOCK`, `_mark_expired()`, `_call(send)` with 401-retry
- [x] `oauth_tokens.py`: single-use refresh token safety — `reload()` inside lock adopts already-rotated pair before retrying provider
- [x] `oauth_tokens.py`: `_unreachable()` / `_reauth()` error constructors; `mark_expired` + `save()` only on provider refusal, not transient errors
- [x] `oauth_tokens.py`: `token_ok()` validator — 8–4096 chars, ASCII, no whitespace
- [x] `oauth_tokens.py`: `load_config()` — provider-generic; reads client id + secret from Secrets Manager; placeholder detection
- [x] `oauth_tokens.py`: `link_secret_name()` — `remediation/tenants/<t>/scm/<provider>-oauth-<sha256[:24]>`
- [x] `oauth_tokens.py`: `save_link()`, `read_link()`, `delete_link()` — provider-generic wrappers
- [x] `oauth_tokens.py`: `rotate_token_copies()` — provider-generic; iterates projects to find connections holding the old token and replaces with new

### Private repo clone seam (Phase 1)

- [x] `service.py`: `PrivateRepoUnsupported` base exception (`code = "private_repo_unsupported"`)
- [x] `service.py`: `PrivateNeedsToken` subclass (`code = "private_needs_token"`)
- [x] `service.py`: `ScmReauthRequired` subclass (`code = "scm_reauth"`)
- [x] `service.py`: `CloneCredentialUnavailable` for transient store errors (retried, never 409)
- [x] `service.py`: `private_repos_enabled()` reads `ARACHNE_PRIVATE_REPOS` env var; default off
- [x] `service.py`: `Service.clone_credentials` seam attribute — None = `DefaultCloneCredentials`; replaceable with job-scoped or App-token provider
- [x] `clone_credentials.py`: `DefaultCloneCredentials.token()` — reads per-connection Secrets Manager token at clone time (never cached)
- [x] `clone_credentials.py`: `CloneCredentialUnavailable` raised on store outage/throttling (never the token in message)
- [x] `clone_credentials.py`: `default_provider()` factory
- [x] `scm/probe.py`: `clone_auth_env()` — `GIT_CONFIG_COUNT/KEY/VALUE` env for `Authorization: Basic base64(user:token)` via `http.<url>.extraheader`; token never in argv/URL/config file
- [x] `scm/probe.py`: `CLONE_USERS` mapping — `github → x-access-token`, `gitlab → oauth2`, `bitbucket → x-token-auth`
- [x] `scm/probe.py`: `redact()` — strips token and all base64 header forms from git stderr
- [x] `api/app.py`: 409 `{error: code, detail}` for all typed clone refusals on scan and fix-job routes
- [x] `infra/mvp/lambda.tf`: API Lambda ephemeral storage raised to 4 GB for repo clone workspace
- [x] `test_private_clone.py`: typed-refusal cases, flag-off fallback to public clone, stderr redaction
- [x] `test_scm_connections.py`: private-repo credential flow, provider mismatch, scope insufficient

---

## Public Threats Endpoint (agent-a025a2f1)

- [x] `api/threats_routes.py`: `build_threats()` — scans all advisories, joins KEV/EPSS, filters HIGH/CRITICAL, KEV-first sort, 12-item cap
- [x] `api/threats_routes.py`: `_summary()` — 160-char cap, control-char strip with regex, ellipsis on truncation
- [x] `api/threats_routes.py`: `_fixed()` — first fixed version from advisory affected ranges (64-char cap)
- [x] `api/threats_routes.py`: `_cves()` — CVE-prefixed IDs from `id` + `aliases`
- [x] `api/threats_routes.py`: `threats_router()` — FastAPI router, 300s in-process memo with `threading.Lock`, graceful 503 on exception
- [x] `api/threats_routes.py`: rate limiter (60 req/min per IP) using existing `RateLimiter` + `_client_ip`
- [x] `api/threats_routes.py`: `Cache-Control: public, max-age=300` response header
- [x] `vulndb/store.py`: `feed_loaded()` — returns ISO timestamp of last S3 feed load, or None for bundled
- [x] `vulndb/store.py`: `news()` — returns stored news document from the loaded news shard
- [x] `vulndb/store.py`: `all_advisories()` — iterable over all loaded advisories for threats scan
- [x] `public/index.html`: "Threat news" section — advisory cards, aggregate counts, KEV additions, vendor chart
- [x] `static/landing.css`: threat-news section layout
- [x] `docs/how-it-works/index.html`: threat-news data flow added
- [x] `test_public_threats.py`: unauthenticated endpoint, 300s memoisation, rate-limit 429, error 503 fallback, news null when no shard

---

## CISA News Shard and Advisory S3 Feed (agent-ae0e91dc)

- [x] `sync/news_feed.py`: `cisa_link()` — HTTPS + `www.cisa.gov` host + no credentials/port validator
- [x] `sync/news_feed.py`: `clean()` — control-char strip + whitespace collapse + length cap
- [x] `sync/news_feed.py`: `_date()` — ISO date regex + `datetime.date.fromisoformat` validation
- [x] `sync/news_feed.py`: `parse_kev()` — 60-day window (KEV_WINDOW_DAYS=60), 40-item cap, vendor 30-day counter, ransomware flag, sort newest-first then by CVE
- [x] `sync/news_feed.py`: `parse_rss()` — `defusedxml` with `forbid_dtd`, `forbid_entities`, `forbid_external`; 20-item cap; RFC-2822 `pubDate` parse
- [x] `sync/news_feed.py`: `sanitize()` — re-applies all field allowlists on read; None when doc is not a valid news doc
- [x] `sync/news_feed.py`: `page_view()` — returns `{fetched_at, kev_recent[:12], vendors[:12], advisories[:8]}`; None when all three lists are empty
- [x] `sync/news_feed.py`: `fetch_news()` — `If-None-Match` conditional GETs for both sources; 304-preservation logic; body-size caps (8 MB KEV, 2 MB RSS); gzip-compress output with `mtime=0`; raises `RuntimeError` only when nothing could be refreshed
- [x] `sync/advisory_feed.py`: news shard (`news.json.gz`) added to 6-hour sync cycle alongside OSV/GHSA/KEV/EPSS
- [x] `vulndb/feed.py`: `AdvisoryFeed.news_shard` field; loaded from S3 alongside other shards
- [x] `vulndb/store.py`: `VulnStore.news()` returns stored news document
- [x] `api/threats_routes.py`: `news` field populated from `news_feed.page_view(vulns.news())`
- [x] `infra/mvp/advisories.tf`: `aws_s3_bucket.advisories` — private, public-access-blocked, `BucketOwnerEnforced`, AES256 SSE
- [x] `infra/mvp/advisories.tf`: TLS-only bucket policy (`aws:SecureTransport = false` → Deny)
- [x] `infra/mvp/advisories.tf`: lifecycle rule — expire `versions/` prefix after 14 days; abort incomplete multiparts after 2 days
- [x] `infra/mvp/advisories.tf`: `advisories_write` IAM policy (Put/Get/List) → `dispatcher` role (inline)
- [x] `infra/mvp/advisories.tf`: `advisories_read` IAM policy (Get/List) → `api` role (inline)
- [x] `infra/mvp/worker.tf`: `advisory_sync` EventBridge Scheduler unit — `rate(6 hours)`
- [x] `docs/sync.md`: news shard and CISA news fetch sources documented
- [x] `test_news_feed.py`: KEV parse, RSS parse, partial-failure preservation, cisa_link validator, sanitize, page_view, fetch_news conditional GET
- [x] `test_advisory_feed.py`: news shard in sync cycle, S3 reader timeout, refused-record filter, cold-start refresh
- [x] `test_public_threats.py`: news field present when shard loaded, null when not

---

## Landing Page Flow Showcase and Docs UX (agent-a0cb6ec7)

- [x] `public/index.html`: "How it works" animated step section (5 steps, scroll-reveal)
- [x] `public/index.html`: Demo/showcase section with workflow illustration
- [x] `public/index.html`: CTA buttons — "Connect a repository" and "Read the docs"
- [x] `static/landing.css`: showcase section layout — grid, step numbers, animation keyframes
- [x] `docs.js`: `enlargeDiagram()` — modal overlay injected on click; ESC + click-outside dismissal; focus-trap
- [x] `docs.js`: enlarge button injected next to every `.mermaid` block after Mermaid renders
- [x] `docs.css`: modal overlay styles — `z-index`, backdrop, responsive full-screen diagram view
- [x] `docs/mcp/install/index.html`: AI-assistant MCP install section — Claude Desktop + Claude Code / Kiro config blocks
- [x] `docs/mcp/authentication/index.html`: PAT creation walkthrough with copy-to-clipboard MCP config JSON
- [x] `app/index.html`: "Use Arachne from your AI assistant" panel in PAT section with copy-to-clipboard MCP block
- [x] `scripts/docs_site/pages/how-it-works.html`: updated source fragment with threat-news data flow
- [x] `scripts/docs_site/pages/mcp-install.html`: AI-assistant section source fragment
- [x] `scripts/docs_site/pages/mcp-auth.html`: PAT + MCP config walkthrough source fragment
- [x] `docs/concepts/index.html`: updated with Bitbucket prerequisites
- [x] `docs/quickstart/index.html`: updated with Bitbucket connect walkthrough
- [x] `docs/security.html`: Bitbucket Admin scope requirement
- [x] `docs/troubleshooting/index.html`: GitLab reconnect + Bitbucket workspace troubleshooting
- [x] `static/version.json`: bumped after each change to trigger reload toast
