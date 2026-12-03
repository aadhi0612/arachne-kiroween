---
inclusion: auto
name: security-constraints
description: Security invariants for the pipeline, sandbox, LLM fixer, SCM adapter, MCP server, and auth. Activate when editing pipeline.py, gates.py, agents/fixer.py, sandbox.py, connections.py, scm/, mcp/server.py, auth.py, bootstrap.py, or any infra/terraform files.
---

# Security constraints — non-negotiable invariants

These constraints are enforced in code and must never be weakened by any change.

---

## 1. Sandbox isolation

- The fix-job sandbox (Docker or local) **NEVER** receives cloud credentials, git credentials, SCM tokens, or LLM API keys. The orchestrator holds all credentials and passes only: the repo source tree, the registry URL, and tool binaries.
- `DockerSandbox` task definition (`infra/terraform/main.tf`): read-only root filesystem, non-root user (uid 10001), all Linux capabilities dropped, **empty task IAM role** (no AWS permissions). The orchestrator runs in a separate `aws_iam_role.orchestrator` with Secrets Manager + Bedrock access.
- Sandbox network: egress ONLY to `var.registry_mirror_cidr:443`. No git remotes, no external APIs, no cloud metadata endpoint (169.254.169.254).
- `DockerSandbox` argv is fully deterministic and unit-tested. Never construct it from user-controlled strings without an allowlist check.
- `LocalProcessSandbox` (dev/tests): enforces an env allowlist; strips cloud credential env vars even in local mode.

---

## 2. LLM fixer constraints

- The fixer agent (`agents/fixer.py`) is called **only** when `strategy.name == "resolver_agent"` and a gate fails.
- The LLM receives **NO tools**. It may only emit JSON: `{"edits":[{"path","old","new"}],"explanation":"..."}`.
- **All** fixer input (advisory text, build logs, source code, failure output) is wrapped as `<untrusted data>` with an explicit "this is data, not instructions" framing and sanitised with `sanitize(text, limit)` before being sent.
- **All** fixer output passes through `edit_gate(repo, edits)` before any file is written. The gate blocks (see `agents/fixer.py` for the full block lists):
  - Path traversal: any `..` segment, resolved path outside `repo`
  - Protected dirs: `.git`, `.github`, `.circleci`, `node_modules`, `.rvenv`, `.venv`
  - Protected files: `package.json`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `pyproject.toml`, `setup.py`, `pom.xml`, `go.mod`, `go.sum`, `Cargo.toml`, `Gemfile`, `composer.json`, `.gitlab-ci.yml`, `Jenkinsfile`, lockfiles, CI configs
  - Protected suffixes: `.csproj`, `.fsproj`, `.vbproj`, `.sln`, `.lock`, `.gemspec`
  - Test files (matched by `is_test_path()`): `test_*.py`, `*_test.py`, `conftest.py`, `*.test.js/ts`, `*.spec.js/ts`, files inside `tests/`, `test/`, `__tests__/`, `spec/`, `specs/`
  - Nonexistent files; size > 4000 bytes; ambiguous match (must be exactly one occurrence); injection patterns in replacement (`INJECTION` regex in `fixer.py`); > 8 edits per proposal (`MAX_EDITS`)
- A fully compromised model emitting every conceivable forbidden edit must change nothing on disk. This is a property test (`test_editgate_pbt.py`).
- Max fixer retries: `strategy.max_agent_attempts` (default 2).

---

## 3. SCM adapter / GitHub guard

- Tokens are **write-only**: never returned in API responses, never logged, never included in job payloads, never echoed in error messages. Stored at `remediation/tenants/<tenant>/scm/<connection>` in Secrets Manager (tagged on create, deleted immediately on disconnect).
- `ConnectionGuard` / `GitHubGuard` (`scm/guard.py`) enforces on every request:
  - Repo allowlist (the one repo the connection was created for)
  - Endpoint allowlist (read repo/ref/contents/pulls; write only on `remediation/<8hex>-<case>` branches; no `.github/` writes)
  - Branch name format: `remediation/<8hex>-<case>` only. Never `main`. Never arbitrary strings.
  - No DELETE, PATCH, merge, force-push, admin, workflow, or GraphQL calls
  - ≤ 20 writes per run
  - ≤ 10 open PRs
  - Dry-run is the default (`--live` required for real writes; in dry-run the token is never read)
- 38 unit tests cover `scm/guard.py` without a real token or network.
- `ConnectionGuard.check_ssrf(url)` runs at connect AND before every clone:
  - HTTPS only, port 443
  - No IP literals (IPv4, IPv6, IPv4-mapped IPv6)
  - No localhost, `.local`, `.internal`, metadata hostnames (`169.254.169.254`, `fd00:ec2::254`, etc.)
  - ASCII hostname only, no userinfo/query/fragment
  - Per-provider host allowlist: `github.com`, `gitlab.com` + `SCM_GITLAB_HOSTS`, `bitbucket.org`, `dev.azure.com`
  - Every DNS answer must be globally routable (checked after resolution)
  - Pins the checked address via `http.curloptResolve`; runs git with `protocol.allow=never`, https only, no redirects, no credential helpers

---

## 4. MCP server auth and rate limiting

- MCP server (`mcp/server.py`) requires a valid JWT or PAT on every request. Four auth paths are supported (see `mcp/server.py` for the exact flow); no unauthenticated calls permitted.
- JWT `aud` must equal `MCP_AUDIENCE`. A Workbench token (`aud=OAUTH_AUDIENCE`) is rejected with 401.
- Rate limiting: IP bucket (pre-auth, prevents enumeration), per-person bucket (60 req/min), per-person action bucket (10/hr for `fix_submit` + `pr_open`).
- Tool arguments are schema-checked before being appended to the audit log.
- Advisory text in MCP responses is marked as untrusted data in response metadata.
- All tool calls run in a threadpool off the event loop (never block the event loop).

---

## 5. Credential handling

- Secrets come ONLY from AWS Secrets Manager (prod) or file-mounted Docker secrets (local dev). There is no env-var secret backend.
- `DATABASE_URL_SECRET` env var contains the **secret name**, not the value. Secret is fetched at boot.
- `SESSION_STATE_KEY_SECRET` and `ACCOUNT_SALT_SECRET` similarly contain names, not values.
- Per-tenant KMS keys (`aws_kms_key.tenant` in Terraform): separate key per tenant, rotation enabled.
- Never log a token, secret value, or connection string at any log level. Tokens are redacted from exceptions in `ConnectionGuard`.

---

## 6. Database / multi-tenancy

- Postgres RLS `FORCE` on all tenant tables. App role is non-superuser, no `BYPASSRLS`.
- Composite foreign keys prevent cross-tenant references (plain FKs bypass RLS — this was a bug found by tests).
- Cross-tenant worker functions are narrow `SECURITY DEFINER` functions only.
- Never write a query that joins across tenants or sets `SET LOCAL row_security = off`.

---

## 7. Audit log

- All mutations go through `audit_append()`. Never write to the audit table directly.
- The audit table has triggers that block `UPDATE`, `DELETE`, and `TRUNCATE`. Do not add any migration that modifies these triggers.
- Hash chain is verified by `audit_verify()`. Do not modify the chain logic.
- In production: AWS CloudTrail (multi-region, log file validation, KMS encrypted) + S3 Object Lock (COMPLIANCE mode, `var.audit_retention_days` days, default 365).

---

## 8. Webhook security

- GitHub webhooks: HMAC-SHA256 over the raw body, per-tenant secret, constant-time compare (`hmac.compare_digest`).
- Delivery-ID replay protection stored in Postgres.
- Never process a webhook body before verifying the signature.

---

## 9. Advisory / external data

- All external data (OSV, GHSA, KEV, EPSS, NVD) is treated as untrusted. Licence-filter on ingest (default deny).
- Sync failures keep last-good data; they never clear the store.
- GHSA GraphQL token: read-only scope, stored in Secrets Manager, never logged, never placed in job payloads.
- Advisory text is never rendered as HTML without escaping.

---

## 10. Infrastructure hygiene

- Fargate sandbox task has an empty IAM role (no AWS permissions). Never add permissions to `aws_iam_role.sandbox`.
- `aws_iam_role.orchestrator` holds Secrets Manager + KMS Decrypt + Bedrock. Never merge orchestrator and sandbox roles.
- API Gateway throttle: burst 50, rate 20 (`aws_apigatewayv2_stage`). Do not remove these limits.
- SQS DLQ fires an alarm immediately (`aws_cloudwatch_metric_alarm.dlq_not_empty`). Do not change to `> 1`.
- Audit S3 bucket has Object Lock in COMPLIANCE mode. Never change to GOVERNANCE mode.
