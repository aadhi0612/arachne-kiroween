# MVP infra report (infra/mvp)

> **OWNER-GATED.** Nothing has been applied. One `terraform plan` was run earlier (local state) against the old
> compute design; that `mvp.plan` file is now **stale** (describes deleted resources). It is gitignored
> (`infra/mvp/.gitignore`: `*.plan`, `*.tfplan`) and can be deleted. No plan was re-run for this change.

Status: `terraform fmt` clean, `terraform init -backend=false` + `terraform validate` = **Success** (aws 6.73.0, random 3.9.1).

## Round 3: compute removed (cost), Amplify Hosting added
Owner directive: no always-on cost. Aurora Serverless v2 has a floor when awake, and ECS + ALB is always-on. Nothing
had been applied, so this was a code deletion, not a teardown.

### Removed
| File (deleted) | What went |
|---|---|
| `network.tf` | VPC, IGW, 2 public + 2 private subnets, route table + associations, ALB/app/db security groups + rules |
| `alb.tf` | ALB, HTTPS + HTTP listeners, api + mcp target groups, `/mcp*` and `/metrics*` listener rules |
| `ecs.tf` | ECR repo + lifecycle policy, ECS cluster + capacity providers, task defs (api/mcp/worker/migrate), 3 services, 4 log groups, exec + task IAM roles/policies |
| `database.tf` | Aurora Serverless v2 PostgreSQL cluster + writer instance, DB subnet group, engine-version data source |

Also removed:
- **monitoring.tf**: the ALB-5xx and Aurora-CPU alarms, the ECS task-failure EventBridge rule + target, and the SNS
  topic, subscription and policy. With the alarms gone nothing published to SNS. The budget emails directly.
- **secrets.tf**: the `db_app`/`db_owner` passwords, the `db_host`/`db_name` locals, and the `database_url` and
  `database_owner_url` secrets.
- **dns.tf**: the apex alias A -> ALB.
- **versions.tf**: `data.aws_partition`, `data.aws_availability_zones` and `local.azs`.
- **variables.tf**: `vpc_cidr`, `image_tag`, `*_desired_count`, `worker_max_poll_seconds`, `cpu_architecture`,
  `llm_provider`, `scm`, `registry_url` and all `db_*`.
- **outputs.tf**: `ecr_repository_url`, `db_cluster_arn`, `db_master_secret_arn` and `migrate_command`.

The app code for these targets is untouched: `docker/Dockerfile`, `worker.py` idle backoff and the Alembic migrations.

### Kept, and why
| File | What | Why |
|---|---|---|
| cognito.tf | user pool (LITE), hosted-UI prefix domain, confidential web client, MCP resource server + public PKCE client | free under 10k MAU; identity is compute-agnostic |
| dns.tf | data `aws_route53_zone` (existing zone), ACM cert + validation records + `aws_acm_certificate_validation` | free; reusable by an API Gateway custom domain or an Amplify domain |
| secrets.tf | `arachne-mvp/{account_identity_salt, session_state_key, oidc_client_secret, billing_webhook_secret}` | app-level, not DB/ECS-specific |
| monitoring.tf | alert-only budget ($100 default; 50/80/100% actual + 100% forecast, emails) | free; consider lowering `monthly_budget_usd` to ~$10 now that idle cost is ~$2 |
| amplify.tf | new: see below | |
| versions.tf | providers, account guard, commented S3 backend; `local.public_url` moved here from alb.tf | |

### Pieces with NO compute target (dangling by design; resolve when the serverless API exists)
1. **No DNS record for `arachne.withaadhi.com`.** The apex alias was deleted (stub comment in `dns.tf`). `site_url`
   output is a *planned* origin only. Decide which host owns the apex: the Amplify UI via
   `aws_amplify_domain_association`, or an API Gateway custom domain.
2. **ACM cert has no consumer.** It is still validated. `aws_acm_certificate_validation` still blocks apply until NS
   delegation is live. A regional API Gateway custom domain in us-east-1 can use it via the `acm_certificate_arn`
   output. The cert covers only the apex: an `api.` subdomain needs a SAN or a new cert. Amplify issues its own cert.
3. **Cognito web client URLs.**
   - `callback_urls = <public_url>/auth/callback` is a FastAPI route. `logout_urls = <public_url>/` is a UI route.
   - Neither host exists. With UI and API split, they may end up on different hosts.
   - Sign-in cannot complete until the callback matches where `/auth/callback` is deployed.
4. **MCP resource server identifier `<public_url>/mcp`.**
   - This is the `MCP_AUDIENCE` the MCP server must be configured with.
   - Nothing serves `/mcp` now.
   - The identifier is only a string. Changing it later replaces the resource server and changes the scope name, so
     MCP clients must re-consent.
5. **Secrets have no reader.** No IAM role in this module grants `GetSecretValue`, so the new compute must be granted
   it. `oidc_client_secret` is still filled from the Cognito web client.
6. **OIDC env for the future API.** The issuer, JWKS, authorize, token and userinfo URLs are now outputs
   (`oidc_issuer`, `oidc_endpoints`), so they are not orphaned locals.

## Amplify Hosting (`amplify.tf`)
- `aws_amplify_app.ui` (platform `WEB`, static) + `aws_amplify_branch.ui` (`var.amplify_branch`, stage PRODUCTION,
  auto-build). Repo: `var.amplify_repository` = `https://github.com/aadhi0612/remediation-ai`. The local remote
  `git@github.com-account1:...` is an SSH host alias Amplify can't use.
- The build spec has no install step. It copies `remediation-framework/src/remediation/api/web/` into `dist/`:
  - `public/index.html` -> `dist/index.html`
  - `app/index.html` -> `dist/app/index.html`
  - `static/app.css` -> `dist/static/app.css`
  
  This matches the absolute `/static/app.css` links. Amplify serves `dist`.
- Rewrites and headers:
  - One rewrite `/app` -> `/app/index.html` (200).
  - **No SPA catch-all**, so unknown paths 404 honestly instead of returning HTML.
  - Security headers: HSTS, nosniff, `X-Frame-Options DENY`, Referrer-Policy.
- Not replicated: FastAPI's session gate on `/app` (`api/app.py:114-119`). On Amplify, `/app` is public HTML. The
  shell still redirects to `/auth/login` when `/auth/me` fails, but it is no longer server-enforced. That is fine,
  since data is only behind the API.
- **Branch caveat:** the UI files exist only on `feature/accounts-billing-scm-ui`, which is **not pushed**. The
  remote has only `main` and `production-grade`. The default `amplify_branch = "production-grade"` build fails until
  this branch is pushed and merged, or the variable is set to a pushed branch that has the files.

### MANUAL STEP (cannot be done by Terraform)
AWS's GitHub integration is the Amplify GitHub App:
1. In a browser, install it for us-east-1 at `https://github.com/apps/aws-amplify-us-east-1/installations/new`. Pick
   the `aadhi0612` account and either all repositories or just `remediation-ai`.
2. Create a GitHub personal access token and pass it only through the environment:
   `TF_VAR_github_access_token=... terraform apply`. Amplify uses it once at CreateApp to bind the installed app. AWS
   doesn't store it, but **Terraform state does** (it is marked sensitive): use the encrypted backend, then revoke the
   PAT after apply.
3. Alternative: leave the token null. The app is then created unconnected and you connect the repo in Amplify console
   > App > "Connect repository". The `repository` drift then shows in later plans.

The first build may need a manual "Run build" in the console if the branch has no new push after the connection.

## CONCERN: the UI calls the API same-origin. This breaks once the UI is on Amplify and the API is elsewhere
Every backend call is a **relative path**. There is no `API_BASE_URL`. Cookies are `__Host-` and `SameSite=Lax`, and
the fetch helper uses `credentials: 'same-origin'`. On Amplify's host all of these 404, or would go to the wrong
origin.

**`web/app/index.html`** (under `remediation-framework/src/remediation/api/`):
- `:49-54` `api()` helper: `fetch(path, {credentials: 'same-origin'})`; on 401 it redirects to `/auth/login`.
- `/v1/...` calls:
  - `:73` `/v1/billing/checkout`
  - `:79` `/v1/usage/requests`
  - `:110` `/v1/usage`
  - `:159`, `:167`, `:175` `/v1/mcp-tokens`
- `/api/...` calls:
  - `:117` `/api/projects`, `/api/findings`, `/api/jobs`
  - `:210` POST `/api/projects`
  - `:222` `/api/projects/{id}/scan`
  - `:240` `/api/findings`
  - `:244`, `:250` `/api/jobs`
  - `:286` `/api/approvals/{id}/{kind}`
  - `:290` `/api/jobs/{id}/open-pr`
- `/auth/...` calls:
  - `:299-300`, `:308` `fetch('/auth/me')` and redirects to `/auth/login`
  - `:304` POST `/auth/logout`, then `location.href='/'`
- `:309` `fetch('/readyz')`

**`web/public/index.html`:** `:27`, `:45`, `:74`, `:80`, `:86`, `:92`, `:98` link to `/auth/login`.

**Server-side same-host assumptions:**
- `auth_routes.py:43-44`: `__Host-sid` / `__Host-oidc` are host-only cookies. `:201` sets `SameSite=lax`.
- `auth_routes.py:177`: post-login redirect `after_login="/app"` is relative, so it lands on the API host, not Amplify.
- `billing_routes.py:58`, `:66`: checkout and portal return to `{base}/app/`.
- `api/app.py:111-123` still serves `/`, `/app` and `/static/app.css` from FastAPI. These are duplicates once Amplify
  serves the UI.

**Options to resolve later (not done here):**
- **(a)** An Amplify **reverse-proxy rewrite**: `/api/<*>`, `/v1/<*>`, `/auth/<*>`, `/readyz` -> the API Gateway URL
  with status 200. This keeps everything same-origin from the browser's view and needs no JS change. Verify that
  cookies and redirects pass through correctly.
- **(b)** Add an `API_BASE` to the JS. This needs CORS with credentials, `SameSite=None` cookies and a
  non-`__Host-` cookie scheme. It is a bigger auth change.
- **(c)** One custom domain with path routing in front of both. That would bring back CloudFront.

Option (a) is the smallest.

## Revised monthly cost (us-east-1 list prices, estimates)
| Item | Idle | Light demo use |
|---|---|---|
| Route 53 hosted zone (existing) + queries | ~$0.50 | ~$0.50 |
| Secrets Manager, 4 secrets x $0.40 (+ API calls) | ~$1.60 | ~$1.60 |
| ACM public cert | $0 | $0 |
| Cognito LITE (<10k MAU) | $0 | $0 |
| Budget alerts (first 2 budgets free) | $0 | $0 |
| Amplify build ($0.01/min; a copy-only build is ~1 min) | $0 | <$0.10 |
| Amplify storage ($0.023/GB) + egress ($0.15/GB served) | ~$0 (<1 MB stored) | <$0.50 |
| **Total** | **~$2/mo** | **~$2-3/mo** |

Notes:
- Amplify's free tier is 1,000 build minutes, 5 GB stored and 15 GB served per month. It applies for **12 months
  after AWS signup**, so don't count on it for an older account. The pay-as-you-go prices above already assume it is
  absent.
- The serverless API (API Gateway, Lambda, DynamoDB) is not included. It is costed in that separate work.
- Secrets Manager is the only real fixed cost. Moving those 4 values to SSM Parameter Store SecureString (standard
  tier, free) would need app `SECRET_PROVIDER` support.

## What the owner must still do (all OWNER-GATED)
1. DNS delegation for `arachne` -> zone Z0755808VG3P6F2YAX3T name servers (`route53_name_servers` output). Confirm
   `dig NS arachne.withaadhi.com` before apply, or ACM validation stalls for up to 45 min.
2. Encrypted, versioned S3 state backend; uncomment it in `versions.tf`. State holds the generated secrets, the Cognito
   client secret and, if used, the GitHub PAT.
3. `aws sts get-caller-identity` must return 471112802887. Set `alert_email` in the gitignored tfvars.
4. The Amplify GitHub App manual step (above). Push or merge the UI branch, and set `amplify_branch`.
5. Run a fresh `terraform plan`: the old `mvp.plan` is stale. Review it before any apply.
6. After the serverless API exists:
   - Pick the hosts and add the DNS record(s).
   - Fix the Cognito callback and logout URLs and the MCP identifier if the host changes.
   - Grant the secret reads.
   - Resolve the same-origin concern.
   - Add Lambda and API Gateway alarms.

## Carried-over concerns (still true)
- Cognito's default email sender sends ~50 emails/day. Move to SES before real sign-ups.
- The Cognito user pool has `deletion_protection = "ACTIVE"`. Flip it before teardown.
- Google sign-in is still a TODO in `cognito.tf`.
- The API bearer path does not accept Cognito tokens. MCP accepts Cognito access tokens (resource-server scope plus
  UserInfo) and `arpat_` PATs.
- `billing_webhook_secret` is a placeholder: billing provider unset.
