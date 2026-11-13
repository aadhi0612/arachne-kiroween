# MVP infra report (infra/mvp)

> **OWNER-GATED.** Nothing has been planned or applied. `terraform plan` / `apply` against account 471112802887
> must not run until the owner has bootstrapped state, delegated DNS, and reviewed the plan output.

Status: written, `terraform init -backend=false` + `fmt` + `validate` = **Success** (aws 6.x, random 3.x; tls provider dropped).
Location: `infra/mvp/` (self-contained root module, own VPC; `infra/terraform/` untouched). Phase 2 (DynamoDB/AgentCore) is out of scope.

## Round 2: one hostname, real cert, Cognito, MCP deployed (this change)
- **One host: `https://arachne.withaadhi.com`** for UI + API + MCP. Approach **(b)**: no CloudFront/S3. `api/app.py`
  already serves `/` (public page), `/app` (session-gated shell) and `/static/app.css` from the image, so a separate
  static origin added nothing but a second host. ALB HTTPS listener: default -> api TG; rule `/mcp`, `/mcp/*` -> new mcp
  TG; rule `/metrics*` -> fixed 404 (both apps expose unauthenticated Prometheus metrics). Same origin => `__Host-sid`
  + `x-csrf-token` work everywhere, no CORS.
- **ACM cert** for arachne.withaadhi.com, DNS-validated through the **existing** zone `Z0755808VG3P6F2YAX3T` (data source
  with a postcondition that its name == domain_name and it is public; never created/managed here). Validation CNAMEs
  are `aws_route53_record`s; `aws_acm_certificate_validation` (45m timeout) gates the listener. Apex **alias A** -> ALB.
  Self-signed cert, `tls` provider and `certificate_arn`/`public_url`/`oidc_*` variables removed.
- **Cognito** (`cognito.tf`): user pool (LITE tier, email as username, email auto-verified by code, 12-char password
  policy, deletion protection on, self sign-up), classic hosted UI on prefix domain `arachne-withaadhi`
  (`var.cognito_domain_prefix`), confidential app client: `code` flow only, scopes `openid email profile`,
  callback `https://arachne.withaadhi.com/auth/callback`, COGNITO IdP only. Matches `OIDCClient` exactly: PKCE S256,
  Basic client auth, ID token iss=`https://cognito-idp.us-east-1.amazonaws.com/<pool>`, aud=client id, nonce echoed,
  boolean `email_verified`. Google federation = commented TODO in `cognito.tf` (needs the owner's Google OAuth client).
- **Config surface unchanged:** bootstrap reads issuer/JWKS/authorize/token/client id from env and only the client
  secret from Secrets Manager, so env vars are derived from the Cognito resources and the Cognito client secret now
  fills the existing `arachne-mvp/oidc_client_secret` (no longer a placeholder).
- **MCP service** (Fargate Spot, 0.5 vCPU/1 GB, desired 0): `MCP_PUBLIC_URL`=host root, `MCP_AUDIENCE`=`<host>/mcp`
  (distinct from the API audience); task role reads database_url + salt only.
- **Client IP fix (auth seam):** `FORWARDED_ALLOW_IPS=<vpc_cidr>` on api + mcp. Without it uvicorn saw the ALB as every
  client, so all users shared the `/auth` 20/min bucket and 5 bad callbacks locked everyone out (same for MCP's IP
  lock). Not `*`: uvicorn then trusts the left-most, spoofable XFF entry; with a CIDR it takes the right-most untrusted
  (ALB-appended) one. uvicorn 0.54.0 (requirements.lock) supports CIDRs.
- **Worker idle backoff** (`worker.py`): 2s doubling to `WORKER_MAX_POLL_SECONDS` (default 60, tfvar
  `worker_max_poll_seconds`), reset after a job; at the cap it disposes the SQLAlchemy pool so no connection is held
  between polls. Test: `tests/test_worker_backoff.py`. **Honest limit:** Aurora pauses only after 600s with zero
  connections, so a 60s poll still keeps it awake, and api/mcp pools pin it regardless. It cuts idle query load; real
  scale-to-zero still = desired counts 0 (or a cap > `db_auto_pause_seconds` if ~10 min job pickup latency is OK).

## Resources
| File | What |
|---|---|
| versions.tf | providers (aws, random); `allowed_account_ids = [471112802887]`; commented S3 backend |
| network.tf | VPC 10.20/16, 2 public + 2 private subnets, IGW, SGs (ALB:80/443 public -> app:8000; app -> db:5432; app egress 443) |
| database.tf | Aurora Serverless v2 PostgreSQL (latest 16.x resolved at plan), min 0 ACU + auto-pause 600s, max 2 ACU, RDS-managed master secret, Data API, encrypted, deletion protection |
| secrets.tf | Secrets Manager `arachne-mvp/{database_url, database_owner_url, account_identity_salt, session_state_key, oidc_client_secret (= Cognito client secret), billing_webhook_secret (placeholder)}` |
| dns.tf | data `aws_route53_zone` (existing Z0755808VG3P6F2YAX3T), ACM cert + validation records + `aws_acm_certificate_validation`, apex alias A -> ALB |
| cognito.tf | user pool, hosted-UI prefix domain, web app client; locals for issuer/JWKS/authorize/token URLs |
| alb.tf | ALB, HTTPS listener (TLS1.3 policy, validated ACM cert) + 80->443 redirect, api + mcp target groups (`/healthz`), listener rules `/mcp*` -> mcp, `/metrics*` -> 404 |
| ecs.tf | ECR repo, cluster (FARGATE + FARGATE_SPOT), task defs api / mcp / worker / migrate, services api (on-demand), mcp + worker (Spot), 4 log groups (14d), IAM |
| monitoring.tf | SNS + email, alert-only Budget, alarms (ALB 5xx, DB CPU), EventBridge ECS service task failures -> SNS |
| outputs.tf | site_url, cognito_hosted_ui, cognito_user_pool_id, oidc_issuer, route53_name_servers, ECR URL, secret names, migrate_command, DB master secret ARN |

Choices: **ALB over API Gateway** (long-running container, cookie sessions, no VPC link/NLB).
**No NAT** (saves ~$33/mo): tasks run in public subnets with public IPs; ingress is ALB-only via SG; DB is private.

IAM (least privilege): execution role = ECR pull on this repo ARN + logs on these 4 log groups. The single `*` is
`ecr:GetAuthorizationToken` (AWS doesn't support resource scoping). Task roles read only their named secrets:
api {database_url, salt, session_state_key, oidc_client_secret}; worker {database_url, salt}; mcp {database_url, salt}; migrate {database_owner_url}.
The app calls GetSecretValue itself (SECRET_PROVIDER=aws), so permissions sit on task roles, not ECS secret injection.

Aurora scale-to-zero: supported (min_capacity 0 + seconds_until_auto_pause) on aurora-postgresql >= 16.3/15.7/14.12/13.15.
It pauses only with zero connections for 600s; any running api/mcp/worker task prevents that (see worker note above).

## Estimated monthly cost (us-east-1, list prices, estimates only)
| Item | Fully idle (desired counts 0, DB paused) | Services up, light demo use |
|---|---|---|
| ALB fixed + LCU | ~$16 | ~$18 |
| ALB public IPv4 (2) | ~$7 | ~$7 |
| Fargate api 0.5vCPU/1GB on-demand | $0 | ~$18 |
| Fargate mcp 0.5vCPU/1GB Spot (new) | $0 | ~$4-6 |
| Fargate worker 1vCPU/2GB Spot | $0 | ~$11 |
| Task public IPv4 (3) | $0 | ~$11 |
| Aurora compute | $0 | ~$44 (0.5 ACU floor 24/7) to ~$60 |
| Aurora storage/backup | <$1 | ~$1 |
| Secrets Manager (6 + RDS master) | ~$3 | ~$3 |
| Route 53 zone (existing) + queries | ~$0.50 | ~$0.50 |
| ACM public cert | $0 | $0 |
| Cognito LITE (< 10k MAU free) | $0 | $0 |
| ECR/CW/SNS (CloudFront/S3 removed) | ~$0.50 | ~$1-3 |
| **Total** | **~$27/mo** | **~$120-135/mo** |

Default budget alert = $100 (`monthly_budget_usd`); raise it if services run full-time.

## What the owner must still do (all OWNER-GATED)
Before `terraform plan`:
1. **DNS delegation (already sent to you):** at the registrar for withaadhi.com, add NS records for `arachne` pointing at
   zone Z0755808VG3P6F2YAX3T's 4 name servers (also the `route53_name_servers` output). Confirm `dig NS arachne.withaadhi.com`
   returns them **before apply**: otherwise apply creates the cert + validation CNAMEs, then waits up to 45 min at
   `aws_acm_certificate_validation` and fails; re-running apply after delegation finishes the job.
2. **State backend:** encrypted, versioned S3 bucket (use_lockfile); uncomment the backend in versions.tf. State holds
   generated passwords, both DB URLs and the Cognito client secret in plaintext.
3. **AWS creds check:** `aws sts get-caller-identity` must return 471112802887.
4. **tfvars** (gitignored): `alert_email` (TODO: real address). Everything else has working defaults; change
   `cognito_domain_prefix` only if `arachne-withaadhi` is taken in us-east-1.
5. Run `terraform plan` and review it before any apply.

After apply (in order):
1. Build + push `docker/Dockerfile` to the ECR repo; set `image_tag` (desired counts default 0).
2. Create DB roles via RDS Data API with the master secret (`rem_owner` BYPASSRLS, `rem_app` NOBYPASSRLS; scripts/bootstrap_roles.sql).
3. Run `migrate_command` (alembic as rem_owner).
4. Set `api_desired_count`/`worker_desired_count` (and `mcp_desired_count`) to 1; confirm the SNS email subscription.
5. Open https://arachne.withaadhi.com, "Sign in" -> Cognito hosted UI -> sign up with email/password -> verify the
   emailed code -> lands on /app.
6. Later: Google sign-in (TODO in cognito.tf, needs your Google OAuth client id/secret); SES for Cognito email.

## Concerns / gaps
- **MCP auth closed for Cognito (follow-up):**
  - `cognito.tf` adds `aws_cognito_resource_server.mcp` (identifier = `MCP_AUDIENCE` = `<public_url>/mcp`, scope
    `invoke`) and a public PKCE client `aws_cognito_user_pool_client.mcp` (no secret, code flow, scopes
    `openid email <MCP_AUDIENCE>/invoke`, redirect URIs from `var.mcp_client_callback_urls`).
  - The web client is unchanged.
  - The MCP task gets `MCP_RESOURCE_SCOPE` and `OIDC_USERINFO_URL`.
  - New outputs: `mcp_client_id`, `mcp_resource_scope`.
  - Cognito matches redirect URIs exactly, so MCP clients that pick a random loopback port need their URI added to
    the variable.
  - The API bearer path still does not accept Cognito tokens.
- **MCP and API bearer tokens have no issuer.** Browser login works (Cognito ID token -> session). But `TokenValidator`
  needs `aud`, `tenant_id`, scopes like `jobs:submit` and (MCP) `account_id`; Cognito access tokens carry `client_id`
  instead of `aud` and none of those claims. So MCP is deployed and routed but no real client can authenticate yet.
  Fix = personal access tokens minted by the app, or a Cognito pre-token-generation Lambda (account_id lives in the app DB).
- Both apps serve `/.well-known/oauth-protected-resource`; on one host the ALB sends it to the API, so MCP's
  `WWW-Authenticate` resource_metadata points at the API's metadata (wrong scopes/resource for MCP). Harmless until the
  token gap above is closed; fix with an RFC 9728 path-suffixed route (`/.well-known/oauth-protected-resource/mcp`).
- Cognito default email sender: ~50 emails/day. Fine for a demo; move to SES before real sign-ups.
- Cognito user pool has deletion protection on (like Aurora): flip both before teardown.
- **Unverified:** whether the Aurora master (rds_superuser) can create a `BYPASSRLS` role. If not, the owner-role design needs adjusting.
- ALB idle timeout is the default 60s: a slow `repos_affected` MCP call over many repos could be cut off.
- `REGISTRY_URL` defaults to the compose-only mirror (won't resolve); `LLM_PROVIDER=mock`, `SCM=local` defaults; github/anthropic secrets not created.
- **Secret reads not granted (by design for MVP defaults):** `github_token` (SCM=github, and the GHSA sync runner), `anthropic_api_key`
  (LLM_PROVIDER=anthropic), and the API's per-tenant `remediation/tenants/<t>/github_webhook` (webhook route). These calls get AccessDenied until
  secrets + task-role grants are added. `PROFILE=prod` does not refuse `LLM_PROVIDER=mock` / `SCM=local`, so the demo runs mock fixes against a local SCM.
- Aurora engine resolved by `version="16", latest=true` is untested until the first plan; `ignore_changes=[engine_version]` prevents surprise upgrades.
- `PROFILE=prod` and `BILLING_PROVIDER` unset (placeholder is refused in prod), so the billing webhook secret is created but unused.
- Worker + MCP on Fargate Spot: worker interruptions rely on job lease expiry (300s); MCP in-flight calls just fail.
- `deletion_protection = true` on Aurora: teardown needs it flipped first.
