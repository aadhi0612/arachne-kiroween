---
inclusion: auto
name: infra-and-deployment
description: AWS infrastructure, deployment procedures, environment variables, and Docker setup. Activate when editing infra/terraform/, docker/, amplify.yml, bootstrap.py, or any deployment-related scripts.
---

# Infrastructure and deployment

## AWS resource inventory (`infra/terraform/main.tf`)

All resources use the `var.name` prefix (default `remediation`), region `us-east-1`.

### Tenant isolation
- `aws_kms_key.tenant`: Per-tenant KMS key, rotation enabled, 30-day deletion window.
- `aws_secretsmanager_secret.tenant`: Paths: `remediation/tenants/<t>/github_app_private_key`, `.../github_webhook`, `.../github_token`.

### Job dispatch (serverless path)
- `aws_sqs_queue.jobs`: Visibility timeout 120s, SSE managed, DLQ after 3 receives.
- `aws_sqs_queue.dlq`: 14-day retention.
- `aws_apigatewayv2_api.http`: HTTP API, JWT authorizer, burst 50/rate 20 throttle. **Do not remove throttle.**
- `aws_apigatewayv2_route.submit`: `POST /jobs` → SQS-SendMessage (direct, no Lambda).
- `aws_pipes_pipe.jobs`: EventBridge Pipe: SQS → Step Functions (batch size 1, FIRE_AND_FORGET).

### Concurrency control (Step Functions + DynamoDB)
- `aws_dynamodb_table.semaphore`: Per-tenant `running` counter + `cap` (from `var.tenants`).
- `aws_sfn_state_machine.job`: Acquire (DDB conditional increment, retry up to 40×) → RunSandbox (Fargate task sync) → Release (DDB decrement). `ConditionExpression: running < cap`.

### Fargate sandbox (repo code)
- `aws_ecs_cluster.this`: Container Insights enabled.
- `aws_ecs_task_definition.sandbox`: 1 vCPU/2 GB, **read-only root filesystem**, **non-root uid 10001**, **all caps dropped**, **empty task IAM role**.
- `aws_security_group.sandbox`: Egress only to `var.registry_mirror_cidr:443`. All inbound denied.
- **Never** add IAM permissions to the sandbox task role. Never give it network access beyond the registry mirror.

### Orchestrator (holds credentials, never runs repo code)
- `aws_iam_role.orchestrator`: Secrets Manager GetSecretValue (tenant prefixes only) + KMS Decrypt + Bedrock InvokeModel/Converse.
- Always keep orchestrator and sandbox in separate task definitions with separate IAM roles.

### Database
- `aws_db_instance.pg`: PostgreSQL 17, multi-AZ, encrypted at rest, managed master password (Secrets Manager), deletion protection, 14-day backup retention, Performance Insights enabled.

### Audit and compliance
- `aws_s3_bucket.audit`: Object Lock COMPLIANCE mode, `var.audit_retention_days` days (default 365), SSE-KMS, all public access blocked. **Do not change to GOVERNANCE mode.**
- `aws_cloudtrail.this`: Multi-region, log file validation, KMS encrypted, writes to S3 + CloudWatch Logs (90-day retention).

### Alarms (all alert to `aws_sns_topic.alarms`)
- DLQ not empty → alarm immediately (threshold 0, treat missing as `notBreaching`).
- Queue age > 1800s → alarm after 2 × 5-min evaluations.
- Step Functions failed executions > 0 → 5 min.
- API Gateway 5xx > 5 → 5 min.

### Terraform outputs
- `api_endpoint` — public API Gateway URL
- `audit_bucket` — S3 bucket name
- `state_machine_arn` — Step Functions ARN

---

## Environment variables (bootstrap.py)

### Required at startup

| Variable | Purpose |
|----------|---------|
| `OIDC_ISSUER` | JWT validator issuer URL |
| `OAUTH_AUDIENCE` | JWT `aud` for Workbench API |
| `OIDC_JWKS_URI` | JWKS endpoint for token verification |
| `PUBLIC_URL` | API public URL and `redirect_uri` base |
| `MCP_AUDIENCE` | JWT `aud` for MCP server |
| `MCP_PUBLIC_URL` | MCP server public URL |
| `DATABASE_URL_SECRET` | Secret **name** (not value) for DB connection string |

### Key optional variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `PROFILE` | — | `prod` enforces prod restrictions (no memory store, salt required) |
| `REMEDIATION_STORE` | `postgres` | `postgres` / `memory` / `dynamo` |
| `REGISTRY_URL` | `http://mirror:4873` | Package registry mirror URL |
| `REGISTRY_MODE` | — | `public` = MultiRegistry, bypass mirror |
| `LLM_PROVIDER` | `mock` | `mock` / `anthropic` / `bedrock` |
| `ANTHROPIC_MODEL` | — | Anthropic model ID |
| `BEDROCK_MODEL_ID` | — | AWS Bedrock model ARN |
| `SCM` | `local` | `local` / `github` |
| `GITHUB_ALLOWED_REPO` | — | GitHub guard repo allowlist |
| `GITHUB_LIVE_WRITES` | — | `1` = real writes (dry-run is default) |
| `KB_ROOT` | repo `enterprise-security-kb/` | Knowledge base path |
| `SYNC_INTERVAL_HOURS` | `0` | Auto-sync interval in worker (0 = disabled) |
| `SYNC_STALE_HOURS` | `48` | Stale data threshold for `/readyz` |
| `OSV_LIVE` | — | `1` = query live OSV API instead of fixtures |
| `ADVISORY_BUCKET` | — | S3 bucket for daily advisory feed |
| `LEASE_SECONDS` | `300` | Job lease duration |
| `WORKSPACE_ROOT` | — | Root for temp job directories |
| `ARACHNE_GENERATE_TESTS` | `1` | Enable smoke test generation |
| `WORKER_MAX_POLL_SECONDS` | `60` | Worker idle backoff cap |
| `SESSION_STATE_KEY_SECRET` | `session_state_key` | Secret name for session encryption key |
| `ACCOUNT_SALT_SECRET` | `account_identity_salt` | Secret name for identity hash salt |
| `SECRET_PROVIDER` | — | `file` / `aws` |
| `SECRETS_DIR` | — | Directory for file-based secrets (local/Docker) |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `DEV_IDP` | — | `1` = start dev OIDC IdP (never in prod) |

---

## Docker setup

### Images
- `docker/Dockerfile`: Base `python:3.13-slim-bookworm`. Installs `nodejs npm git`. Copies `requirements.lock` + app code. Creates user `app` (uid 10001). `WORKSPACE_ROOT=/work`. Default CMD: `uvicorn remediation.bootstrap:api_app --factory --host 0.0.0.0 --port 8000`.
- `docker/Dockerfile.codebuild`: For AWS CodeBuild fix jobs.
- `docker/Dockerfile.lambda`: For AWS Lambda deployment.
- `docker/toolchains/`: Per-ecosystem toolchain images (Maven, Gradle, Cargo, Bundler, NuGet, Go, PHP).

### Local dev stack (`docker-compose.yml`)
Services: `postgres` (17, scram-sha-256), `mirror` (Verdaccio, port 4873), `devidp` (OIDC IdP, port 9000), `migrate` (Alembic), `api` (port 8000), `mcp` (port 8001), `worker`.

```bash
docker-compose -f docker/docker-compose.yml up --build
# or:
make up
```

Default env for `docker-compose`: `PROFILE=dev`, `LLM_PROVIDER=mock`, `SCM=local`, `REGISTRY_URL=http://mirror:4873`.

---

## Amplify deployment (CDN/static)

`amplify.yml` builds the static web UI:
1. Copies `public/index.html` → `dist/index.html`
2. Copies `public/simulator.html` → `dist/simulator/index.html`
3. Copies `app/index.html` → `dist/app/index.html`
4. Copies `static/` → `dist/static/`
5. Copies `docs/` → `dist/docs/`

**Before deploying**: run `python scripts/web_build.py` to stamp asset hashes and inject the theme bootstrap script. The `--check` flag verifies staleness without writing (run in CI).

---

## CI/CD workflows

| Workflow | Trigger | Jobs |
|----------|---------|------|
| `ci.yml` | Push / PR | test (pytest + ruff + eval), security (bandit + pip-audit + SBOM), iac (terraform validate) |
| `osv-api-drift.yml` | Weekly Mon 05:41 UTC + PR touching `osv_client.py` | `check_osv_swagger.py` → opens GitHub issue on drift |
| `sync.yml` | Every 6 hours + manual | `python -m remediation sync --source all` → `build_golden.py` → PR if data changed |

### Deployment review procedure (`docs/deploy.md`)
1. Run `terraform plan` from a local machine with read-only AWS access.
2. Review plan output for drift from known state.
3. Submit for peer review.
4. Apply only after two approvals.
5. Never run `terraform apply` from CI — it is a manual, reviewed step.

---

## Production checklist before any deploy

- [ ] `make test` passes (all 81 test files)
- [ ] `make lint` passes (ruff)
- [ ] `make sast` passes (bandit, no medium+ issues)
- [ ] `make audit` passes (pip-audit, no known vulnerabilities in requirements.lock)
- [ ] `make sbom` generates a valid `sbom.cdx.json`
- [ ] `terraform init -backend=false && terraform validate` passes
- [ ] `python scripts/web_build.py --check` passes (no stale asset stamps)
- [ ] `python scripts/docs_site/build.py --check` passes (no stale docs output)
- [ ] All Alembic migrations have a down-migration
- [ ] No secrets in any committed file (checked by `bandit` SAST rule B105/B106/B107)
- [ ] `GITHUB_LIVE_WRITES` is not set to `1` in any test fixture or CI config
