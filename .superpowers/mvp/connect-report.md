# Connect any source control (phase 1) - report

Branch `feature/accounts-billing-scm-ui`, base 7907ce6. Not pushed. No terraform plan/apply, no AWS calls.

## Delivered
1. **Connect page** (`api/web/app/index.html`, `static/app.css`): five provider cards (GitHub, GitLab, Bitbucket, Azure DevOps, Any Git). Each has an inline SVG mark built with `createElementNS`, a one-line description and its own label, placeholder and hint. Short forms and URLs are both accepted and normalised. GitLab has an optional self-hosted host. The Access step offers "Public repository" (the default) or "Add a token". The token field is a password field with Show/Hide and per-provider scope help linked to vendor docs. The private-repo limit is stated in plain words, and "PR beta" labels mark the beta providers. Client-side errors show inline, and server field errors map to the matching input. There are no blocking dialogs. A "Connected repositories" list shows badges (provider, public/private/unknown, "PRs enabled[ · beta]" or "scan & fix only · patch export") with Add/Replace token and a two-step Disconnect. The dashboard repos table shows provider badges.
2. **Backend**:
   - `scm/registry.py` handles parsing, host allowlist and DNS public-address checks (SSRF), clone URLs and the provider-to-adapter mapping.
   - `scm/probe.py` does the anonymous visibility probe and runs hardened git: https only, no redirects, no credential helper, IP pinned via `http.curloptResolve`.
   - `connections.py` + `api/scm_routes.py` provide `/v1/scm/connections`: POST/GET, DELETE, POST `/{id}/token`. They need a session + CSRF. Connecting needs `projects:write`; token, rotate and delete need `projects:write` + `pr:open` (owner/admin). Every action is audited without the secret, and `repo_limit` applies through `check_add_project`.
   - A connection is a project row with a server-owned `params.scm` block, so memory, DynamoDB and Postgres all store it with no migration. `/api/projects` can neither set nor overwrite that block.
   - `ProjectRepo.delete` was added. On Postgres it raises Unsupported when the project has jobs (FK); the API then returns a 409 and the token is still removed.
   - `local_path` is refused in prod.
3. **Adapters**: `scm/gitlab.py`, `scm/bitbucket.py` and `scm/azure.py` sit on `scm/rest.py`, which handles retries (429/5xx with Retry-After), no redirects and token redaction. `ConnectionGuard` limits each token to its one repository and an endpoint allowlist, `remediation/` branches, PR base = default branch, and a write budget. It also blocks deletions, CI files and extra body fields. All checks run before any I/O. GitHub connections use GitHubAdapter with a per-repo `GitHubGuard(dry_run=False)`.
4. **Tokens**: write-only, via `SecretWriter` (AWS Secrets Manager / file / `MemorySecretStore`), stored under `remediation/tenants/<t>/scm/<id>`. Disconnect deletes the secret immediately. `infra/mvp/lambda.tf` grants the API role Create/Tag/Put/Get/Describe/Delete on that prefix only; `terraform fmt` and `validate` pass in a scratch copy. The CodeBuild role is unchanged (Ruling 31). Scans and jobs on a private connection get a 409 `private_repo_unsupported`.
5. **Patch export**: `GET /api/jobs/{id}/patch` returns the diff with `git apply` instructions. Every verified job shows a "Download patch" button. "Open PR" turns a `pr_unavailable` 409 (no token, Any Git, provider error) into an inline patch offer.
6. **Login failure page** (`api/login_error.py`): branded and theme-aware. The HTTP status is kept, and the JSON body is still returned unless Accept prefers text/html. Each known failure has its own explanation. The resend link comes from `OIDC_VERIFY_URL`.
7. **Polish**: the active nav tab in dark mode is now a themed glow, and so are the landing page's active toggles. In dark mode the spider's shell and collar get a lifted tone plus emissive.
8. **Docs**: Quickstart now has "Connecting repositories" (scope table) and "Download the patch" sections; Concepts has "Connecting repositories"; `docs/security.md` was updated. Both pages were regenerated, and the web build stamps were refreshed.

## Verified vs mocked
- **Live-tested**: nothing new against real providers.
- **Unit tests with mocked HTTP and DNS**:
  - parsing and SSRF: `test_scm_registry.py`, 100 cases
  - adapters against the documented request/response shapes, including 401/403/404/429/5xx and redirects: `test_scm_adapters.py`
  - API, roles, tenants, `repo_limit`, the private 409 and token leaks (responses, logs and the audit table): `test_scm_connections.py`
  - a GitLab MR opened through the connection's own adapter (mocked HTTP)
  - a downloaded patch applied to the fixture repo with real `git apply`
- **Mutation checks**: 12/12 safeguards killed.
- **Browser** (Playwright + system Chrome, real app over the memory store, mocked network): light/dark at 1440 and 390, every provider connected, the token form, both error states, and the login pages (403 and 400). No horizontal overflow, no page errors, no dialogs. Screenshots are in `connect-shots/`.

## Rough edges
- GitLab, Bitbucket and Azure DevOps PR creation is beta; it has not been run against a live account.
- Connecting does not check that the token can actually access the repo; a bad token only shows up when the PR is opened.
- Visibility is "unknown" when the provider is rate limited or unreachable; scans and jobs are still allowed in that case.
- After Disconnect, findings stay stored but are no longer listed. Job history is kept.
- A downloaded patch does not consume a use; only an opened PR does.
- The commit trailer follows the harness reminder (Opus 5.5), not the Sonnet 5.5 line in the brief.

## Test runs
- Full suite (before the last two small fixes): 2284 passed, 5 skipped, 5 failed.
  - Four failures were in `test_checkout_token.py`. Its tests call `Service.checkout` with a stand-in `self`; that is fixed by making `scm_block` and `require_public` static, and those tests pass now.
  - The fifth was `test_worker_schedule.py::test_every_scheduled_unit_does_its_work`. It is flaky on the base commit too: it failed 4 of 15 runs with my changes stashed.
- Targeted re-run after the fixes: checkout, worker-schedule, scm-connections and web-ui tests are green, apart from that flaky test.
- The new tests are `test_scm_registry.py`, `test_scm_adapters.py` and `test_scm_connections.py`, plus the `test_web_ui.py` additions.
- Ruff is clean on new files; touched files have no findings beyond the baseline.
