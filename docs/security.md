# Security model

- **AuthN/Z**: OAuth 2.1 resource server. JWT access tokens validated against issuer JWKS; algorithm allowlist; `aud` must equal this resource, so a token
  minted for another service (or for the Workbench, when presented to MCP) is rejected; scopes per route/tool; tenant claim required; RFC 9728 metadata
  and `WWW-Authenticate` challenges. **No token passthrough**: inbound tokens are never forwarded; SCM/LLM calls use the orchestrator's own credentials.
- **Tenant isolation**: Postgres RLS (FORCE) on every tenant table; app role is non-superuser, no BYPASSRLS; composite FKs prevent cross-tenant references
  (a bug the tests found: plain FKs bypass RLS); cross-tenant worker functions are narrow SECURITY DEFINER functions.
- **Secrets**: only from a secret store (AWS Secrets Manager, or file-mounted docker secrets locally). No env-var secret backend exists. Per-tenant KMS keys in IaC.
- **Prompt injection**: the fixer LLM gets no tools. Repo source, build logs and advisory text are wrapped as untrusted data; output is JSON edits that a
  deterministic `EditGate` filters (no tests, manifests, lockfiles, CI, path escape, suspicious content; single exact match; size/count caps). Test: a fully
  compromised model emitting every forbidden edit changes nothing.
- **Sandbox**: `LocalProcessSandbox` (env allowlist, no cloud/git creds, timeouts) is what tests/demo use. `DockerSandbox` builds a locked-down `docker run` argv
  (read-only, caps dropped, mirror-only network) whose argv is unit-tested and which has now run real jobs (see below and [toolchains](toolchains.md)). Git credentials stay with the orchestrator, which pushes only the reviewed file map.
- **Webhooks**: HMAC-SHA256 over the raw body, per-tenant secret, constant-time compare, delivery-id replay protection stored in Postgres.
- **Audit**: append-only table (triggers block UPDATE/DELETE/TRUNCATE; app role can only call `audit_append`), hash chain verified by `audit_verify()`; IaC adds CloudTrail + S3 Object Lock.
- **Supply chain of this repo**: `requirements.lock` fully pinned; CycloneDX SBOM (`make sbom`); CI runs bandit (SAST), pip-audit (dependency scan), ruff, tests.
- **Sync secrets**: the GitHub GraphQL token is read only from the secret store (`github_token`); the unauthenticated path uses the public git repo. Sync records are licence-filtered (default deny) and attributed; failures keep last-good data.
- **GitHub token guard** (`scm/guard.py`): the operator token is a broad classic token, so limits are in code: repo allowlist, endpoint allowlist (no DELETE/PATCH/merge/force-push/admin/workflow/GraphQL), branches only `remediation/<8hex>-<case>`, never `main`, no `.github/` writes, <=20 writes per run, <=10 open PRs, dry-run by default (`--live` for writes; in dry-run nothing is sent and the token is never read). See [testbed](testbed.md).
- **Docker sandbox** is now exercised: `--internal` network + allowlisting proxy, see [toolchains](toolchains.md).
- **Billing webhook inbox**: `billing_events` stores each provider webhook payload verbatim and is reachable only through system-scope definer functions. Payload retention (how long, and what a real adapter must redact) is undecided until a real provider adapter exists.
