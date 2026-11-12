# MVP infra report (infra/mvp)

> **OWNER-GATED.** Nothing has been planned or applied. `terraform plan` / `apply` against account 471112802887
> must not run until the owner has bootstrapped state and reviewed the plan output.

Status: written, `terraform init -backend=false` + `fmt` + `validate` = **Success** (aws 6.73.0, random 3.9.1, tls 4.4.2).
Location: `infra/mvp/` (self-contained root module, own VPC; `infra/terraform/` untouched). Phase 2 (DynamoDB/AgentCore) is out of scope.

## Resources
| File | What |
|---|---|
| versions.tf | providers; `allowed_account_ids = [471112802887]`; commented S3 backend |
| network.tf | VPC 10.20/16, 2 public + 2 private subnets, IGW, SGs (ALB:80/443 public -> app:8000; app -> db:5432; app egress 443) |
| database.tf | Aurora Serverless v2 PostgreSQL (latest 16.x resolved at plan), **min 0 ACU + auto-pause 600s**, max 2 ACU, RDS-managed master secret, Data API on, encrypted, deletion protection |
| secrets.tf | Secrets Manager `arachne-mvp/{database_url, database_owner_url, account_identity_salt, session_state_key, oidc_client_secret, billing_webhook_secret}` from `random_password`; last two are placeholders (`ignore_changes`, overwrite out-of-band) |
| alb.tf | ALB, HTTPS listener (TLS1.3 policy) + 80->443 redirect, target group health `/healthz`; self-signed cert imported to ACM unless `certificate_arn` given |
| ecs.tf | ECR repo (scan on push, keep 10), cluster (FARGATE + FARGATE_SPOT), task defs api / worker / migrate (one-off), services api (on-demand) + worker (Spot), log groups (14d), IAM |
| ui.tf | private S3 bucket + CloudFront (OAC, default cert, managed security headers). No objects uploaded |
| monitoring.tf | SNS + email, alert-only Budget (50/80/100% actual, 100% forecast), alarms: API 5xx (target+ELB), DB CPU; EventBridge rule for ECS task failures -> SNS |
| outputs.tf | api_url, ui_url, ECR URL, secret names, `migrate_command`, `ui_sync_command`, DB master secret ARN |

Choices: **ALB over API Gateway** (long-running container, cookie sessions, no VPC link/NLB). **S3+CloudFront over Amplify** (no repo/build pipeline for static files).
**No NAT** (saves ~$33/mo): tasks run in public subnets with public IPs; ingress is ALB-only via SG; DB is private.

IAM (least privilege): execution role = ECR pull on this repo ARN + logs on these 3 log groups. The single `*` is
`ecr:GetAuthorizationToken` (AWS doesn't support resource scoping). Task roles read only their named secrets:
api {database_url, salt, session_state_key, oidc_client_secret}; worker {database_url, salt}; migrate {database_owner_url}.
The app calls GetSecretValue itself (SECRET_PROVIDER=aws), so permissions sit on task roles, not ECS secret injection.

Aurora scale-to-zero: supported (min_capacity 0 + seconds_until_auto_pause) on aurora-postgresql >= 16.3/15.7/14.12/13.15; module resolves latest 16.x.
**Caveat:** it pauses only with zero connections. The worker polls every 2s and the API holds a pool, so the DB stays at >= 0.5 ACU whenever either runs.

## Estimated monthly cost (us-east-1, list prices, estimates only)
| Item | Fully idle (desired counts 0, DB paused) | Services up, light demo use |
|---|---|---|
| ALB fixed + LCU | ~$16 | ~$18 |
| ALB public IPv4 (2) | ~$7 | ~$7 |
| Fargate api 0.5vCPU/1GB on-demand | $0 | ~$18 |
| Fargate worker 1vCPU/2GB Spot | $0 | ~$11 |
| Task public IPv4 (2) | $0 | ~$7 |
| Aurora compute | $0 | ~$44 (0.5 ACU floor 24/7) to ~$60 |
| Aurora storage/backup | <$1 | ~$1 |
| Secrets Manager (6 + RDS master) | ~$3 | ~$3 |
| CloudFront/S3/ECR/CW/SNS | ~$1 | ~$2-4 |
| **Total** | **~$27/mo** | **~$110-130/mo** |

Default budget alert = $100 (`monthly_budget_usd`); raise it if services run full-time.

## Before `terraform plan` can run (owner-gated)
1. **State backend:** create an encrypted, versioned S3 bucket (use_lockfile) and uncomment the backend in versions.tf.
   State will hold generated passwords, both DB URLs and the self-signed TLS private key in plaintext.
2. **AWS creds check:** `aws sts get-caller-identity` must return 471112802887 (the provider refuses any other account).
3. **tfvars** (gitignored): `oidc_issuer`, `oidc_jwks_uri` (required), `alert_email` (TODO: owner's real address; default is a placeholder),
   optional `oidc_client_id/authorize_url/token_url`, `certificate_arn`.
4. Plan makes real read calls (AZs, aurora engine versions), so it cannot be run offline.

## After apply (in order)
1. Build + push `docker/Dockerfile` to the ECR repo; set `image_tag` (desired counts default to 0 so the first apply doesn't crash-loop).
2. Create DB roles via RDS Data API with the master secret (`db_master_secret_arn`): `rem_owner` (LOGIN BYPASSRLS, owns DB/schema public) and
   `rem_app` (LOGIN NOBYPASSRLS), using the passwords inside the `database_owner_url` / `database_url` secrets (see scripts/bootstrap_roles.sql).
3. Run `migrate_command` (alembic 0001-0008 as rem_owner).
4. Set api/worker desired counts to 1; `ui_sync_command` once the UI dir exists; confirm the SNS email subscription.

## Concerns / gaps
- **No IdP provisioned.** API refuses to start without OIDC_ISSUER/JWKS; devidp must not run in prod per docs/deploy.md. Pick Cognito (cheapest add) or similar. Top blocker for a working login.
- **Unverified:** whether the Aurora master (rds_superuser) can create a `BYPASSRLS` role. If not, the owner-role design needs adjusting.
- **Two origins:** UI on *.cloudfront.net, API on the ALB with a self-signed cert -> browsers warn; cross-origin XHR/session cookies will break. Serve the signed-in shell from the API (it already serves ui.html) until a real domain puts both behind one host/CloudFront.
- **MCP service not deployed** (scope was API + worker); needs a third service + ALB route.
- `REGISTRY_URL` defaults to the compose-only mirror (won't resolve); `LLM_PROVIDER=mock`, `SCM=local` defaults; github/anthropic secrets not created.
- **Secret reads not granted (by design for MVP defaults):** `github_token` (SCM=github, and the GHSA sync runner), `anthropic_api_key`
  (LLM_PROVIDER=anthropic), and the API's per-tenant `remediation/tenants/<t>/github_webhook` (webhook route). These calls get AccessDenied until
  secrets + task-role grants are added. `PROFILE=prod` does not refuse `LLM_PROVIDER=mock` / `SCM=local`, so the demo runs mock fixes against a local SCM.
- Aurora engine resolved by `version="16", latest=true` is untested until the first plan; `ignore_changes=[engine_version]` prevents surprise upgrades.
- `PROFILE=prod` and `BILLING_PROVIDER` unset (placeholder is refused in prod), so the billing webhook secret is created but unused.
- Worker on Fargate Spot: interruptions rely on job lease expiry (300s) to retry.
- `deletion_protection = true` on Aurora: teardown needs it flipped first.
