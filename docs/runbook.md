# Runbook

## Health and signals
- `/healthz` liveness (no deps). `/readyz` pings Postgres (503 `db_unavailable`). `/metrics` Prometheus text: `http_requests_total`, `http_request_seconds`, `jobs_total{outcome}`,
  `gate_results_total{gate,status}`, `github_rate_limit_waits_total`, `github_conditional_hits_total`, `mcp_tool_calls_total{tool,result}`. Keep `/metrics` off the public listener.
- Logs are JSON with `request_id` and `tenant`; secrets-like fields are redacted. Tracing: `obs.span` uses OpenTelemetry when a provider is configured, otherwise no-op.

## Common situations
| Symptom | Check | Action |
|---|---|---|
| Jobs stuck `running` | `select id, locked_by, locked_until from jobs where status='running'` | Workers reap expired leases each loop (`reap_expired_jobs`); a job is retried until `max_attempts`, then `dead`. Force: `select reap_expired_jobs()`. |
| Jobs `dead` | `select id, error from jobs where status='dead'` | Fix the cause, re-submit with a NEW idempotency key (same key returns the dead job by design). |
| One tenant starved | `tenants.max_concurrency`, running count | Raise cap: `update tenants set max_concurrency=...` as owner. |
| PR will not open | job outcome must be `verified` and the `open_pr` approval `approved` | Approve in Workbench; `unverifiable`/`failed` never open PRs. |
| GitHub 403/429 | `github_rate_limit_waits_total`; logs `github backoff` | Adapter waits for `Retry-After`/reset up to 120s then fails the job (retried with backoff). Reduce schedule frequency. |
| Webhook 401 | tenant secret name `remediation/tenants/<tenant>/github_webhook` | Rotate/set secret; duplicates return `duplicate_ignored` by design. |
| MCP 403 `insufficient_scope` | token scopes | Issue token with the needed `mcp:<tool>` scope; write tools are separate scopes. |
| Audit tamper suspicion | `select audit_verify();` | Returns 0 if the chain is intact, else the first broken id. Compare with CloudTrail/S3 Object Lock copy. |

## Operations
- Migrations: `python -m remediation.migrate_cli` (owner role). Roles: `scripts/bootstrap_roles.sql`. The app role must stay NOBYPASSRLS/NOSUPERUSER; `test_app_role_is_not_privileged` guards it.
- Rotate a tenant secret: put a new value in Secrets Manager; the adapter reads the secret on every call (no process cache).
- Onboard a tenant: `Database.create_tenant`, add KMS key + secrets in `var.tenants`, create projects through the API.
- Data refresh: `make golden` (needs network) rebuilds the golden set; commit the diff and review `golden_rejects.json`. KEV/EPSS and live advisories refresh via `make sync` / the sync workflow / `SYNC_INTERVAL_HOURS` on workers (see [sync](sync.md)). `/readyz` reports `data.stale`; failed syncs keep last-good data (`select * from sync_runs order by id desc limit 20`).
