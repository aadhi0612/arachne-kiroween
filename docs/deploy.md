# Deploying to AWS (review first - nothing here has been applied)

**No deployment was performed while building this repo.** The Terraform in `infra/terraform` was checked only with `terraform init -backend=false && terraform validate`.
It has never been planned against a real account, so expect to fix account-specific issues (quotas, VPC endpoints, naming) at plan time.

## What it creates
API Gateway HTTP API (JWT authorizer) -> SQS (+DLQ) -> EventBridge Pipe -> Step Functions (one execution per job) with a DynamoDB semaphore for per-tenant
concurrency caps -> Fargate sandbox task (empty task role, egress only to the registry mirror CIDR). Orchestrator IAM role (Secrets Manager, tenant KMS keys,
Bedrock invoke). Per-tenant KMS key + Secrets Manager entries (names only). RDS Postgres 17 (encrypted, managed master password). CloudTrail -> S3 bucket
with Object Lock (COMPLIANCE) + CloudWatch Logs. CloudWatch alarms (DLQ, queue age, SFN failures, API 5xx) -> SNS.

## Before you apply
1. Read `infra/terraform/*.tf`. Decide: existing VPC/subnets (required vars), registry mirror (CodeArtifact/Artifactory) and its CIDR, tenants map, Bedrock model ARNs.
2. Build and push the image (`docker/Dockerfile`) to ECR; pass its digest as `image_uri`.
3. Create `prod.tfvars` (never commit; `*.tfvars` is gitignored).
4. Create DB roles: run `scripts/bootstrap_roles.sql` as admin (passwords supplied by you via `psql -v`), then run migrations: `python -m remediation.migrate_cli` with the owner URL stored in Secrets Manager.
5. Set secret VALUES out-of-band (`aws secretsmanager put-secret-value`) for each tenant: `github_app_private_key`, `github_webhook`, `github_token` (dev only). Terraform creates names only.
6. Real IdP: set `oidc_issuer`, `oidc_audience`; the dev IdP (`devidp.py`) must not be deployed.
7. Metering: set `PROFILE=prod` on api, mcp and worker (any other value runs jobs without an account unmetered; unset defaults to prod). Store the `account_identity_salt` secret (startup fails without it in prod). Make the IdP put the person's account id in the access-token claim named by `OIDC_ACCOUNT_CLAIM` (default `account_id`); in prod, bearer submits without it are refused (403 `account_required`).
8. Known gaps to close first (see [limitations](limitations.md)): wire the SQS/Step Functions message to the worker/sandbox contract; semaphore reconciler; DockerSandbox/Fargate sandbox end-to-end test.

## Run
```bash
scripts/deploy.sh -var-file=prod.tfvars          # init + validate + PLAN only, writes infra/terraform/tfplan
# review the plan, then:
scripts/deploy.sh --apply -var-file=prod.tfvars  # asks you to type the account id
```
Rollback: `terraform destroy` is blocked in places by design (Object Lock COMPLIANCE retention, RDS deletion protection, KMS deletion window). Plan teardown deliberately.
