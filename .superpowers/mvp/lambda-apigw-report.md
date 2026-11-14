# Lambda + API Gateway + CloudFront: report

BASE `2a62444af94b9098930ac947ed5ca5e697462946` · branch `feature/accounts-billing-scm-ui`
Commits: `6cbd453` (Part A: packaging), `7257412` (Part B: Terraform), `6950b47` (this report), plus a follow-up commit (client IP via a CloudFront Function, prod-env DynamoDB boot test, lock-file order).
Nothing was planned or applied. `terraform fmt -check` and `validate` (after `init -backend=false`) pass.

## Part A: what was built

| File | What |
|---|---|
| `remediation-framework/src/remediation/lambda_entry.py` | `handler = Mangum(app, lifespan="off")`. `app` is a `Router` over the Workbench app and the MCP app, both built at import over one Service. |
| `remediation-framework/src/remediation/lambda_worker.py` | `handler(event, context)`: one discrete worker pass, for a future scheduled or queue-triggered function. |
| `remediation-framework/src/remediation/bootstrap.py` | `api_app(svc=None)` and `mcp_app(svc=None)` can now share one Service. The defaults are unchanged. |
| `docker/Dockerfile.lambda` | Image based on `public.ecr.aws/lambda/python:3.13`, plus git, node and npm. Runs `requirements.lock`; the image has the code and the KB. `HOME`, `WORKSPACE_ROOT` and `LOCAL_SCM_DIR` point under `/tmp`. |
| `requirements.lock` | Adds `mangum==0.22.0`. The project installs from the lock file; `pyproject.toml` has no dependency list. |
| `remediation-framework/tests/test_lambda_entry.py` | 13 tests (see below). |
| `remediation-framework/docs/mcp-client-setup.md` | Notes the hosted endpoint `<site>/mcp`. |

### Route split: MCP runs in the same Lambda, with a path router instead of `app.mount`

Both apps define `/healthz`, `/metrics` and `/.well-known/oauth-protected-resource`. MCP's own route is `/mcp`, so mounting it at `/mcp` would put the endpoint at `/mcp/mcp`. A separate Lambda would double the cold starts and need a second bootstrap.

A small ASGI `Router` in `lambda_entry.py` decides where each request goes. It needs no refactor of either app:

- `/mcp` goes to MCP `/mcp`.
- `/mcp/<x>` goes to MCP `/<x>` (mount semantics). So `/mcp/.well-known/oauth-protected-resource`, `/mcp/healthz` and the documented `/mcp/mcp` all work.
- `/.well-known/oauth-protected-resource/mcp`, the RFC 9728 location, goes to MCP's metadata.
- Every other path goes to the Workbench app. The Workbench app keeps its own root `/.well-known/...` metadata, unchanged.

`MCP_PUBLIC_URL` and `MCP_AUDIENCE` are both `https://arachne.withaadhi.com/mcp`. That value is the Cognito resource-server identifier, the endpoint, and the metadata `resource`.

### CloudFront origin check and client IP

API Gateway sees CloudFront's edge as the client. Without a fix, the `/auth` per-IP limiter and the MCP pre-auth IP lockout would put every user into one bucket.

- CloudFront sends a secret `x-origin-verify` header. The value is a random password stored in Secrets Manager.
- The Router refuses any request without that header with 403, before either app sees it, and removes the header before passing the request on.
- Only when the header is valid does the Router take the client IP from `x-viewer-ip`. A viewer-request CloudFront Function on every API behaviour overwrites that header with `event.viewer.ip`, so the client cannot choose it.
- I did not use `cloudfront-viewer-address`. The managed policy's documentation does not say whether it carries that header, or whether CloudFront overwrites a value the client sends.
- `PROFILE=prod` refuses to start without `ORIGIN_VERIFY_SECRET_NAME`.

### Cold start

Everything is built once per execution environment, at import, during Lambda's init phase: settings, the secrets provider, the boto3 DynamoDB client, the store, the Service, and both apps. The handler body only translates the event.

The test `test_bootstrap_runs_once_at_import_not_per_request` asserts that `build_service` runs exactly once across repeated invocations. In the emulator, init took about 1.0–1.4 s and warm requests took 2–5 ms.

### Container image rather than zip

The dependencies include psycopg-binary, cryptography and cffi (C extensions), and the job pipeline also needs node, npm and git. That is far over the 250 MB unzipped limit for zip packages plus layers. The image is about 1.0 GB uncompressed and builds the same way as `docker/Dockerfile`.

### Verified

- **Pytest:** `test_lambda_entry.py` (13 tests) imports the real module under a deploy-shaped env and invokes `handler` with synthetic HTTP API v2.0 events. The env uses the memory store, file secrets, browser login configured, and `PROFILE=test`. The tests cover:
  - `GET /` returns 200 with the HTML page.
  - `GET /v1/usage` with a `__Host-sid` cookie in the event's `cookies[]` returns 200 and a real ledger status. Without the cookie it returns 401.
  - `/auth/me` returns a CSRF token. A POST without that token returns 403.
  - Requests with the origin header missing or wrong return 403.
  - MCP returns 401 with `WWW-Authenticate` pointing at `<site>/mcp/.well-known/...`. Both metadata URLs return `resource=<site>/mcp`.
  - An MCP `tools/list` call with a real PAT returns 200.
  - The viewer IP is parsed for IPv4 and IPv6. It is not trusted when no secret is configured.
  - Prod refuses to start without the origin secret.
  - The worker handler reaps on an empty queue, respects `max_jobs`, and stops when not enough time remains.
  - **The shipped env boots** (`needs_docker`): the exact `lambda.tf` env (`PROFILE=prod`, `REMEDIATION_STORE=dynamodb`, mock LLM, local SCM, `BILLING_PROVIDER=none`) on DynamoDB Local. The module imports, `/` returns 200, `/v1/usage` with a session returns 200, MCP returns 401, and a request without the origin header returns 403. Only the secret provider differs: file instead of Secrets Manager.
- **Lambda runtime emulator:** `docker build -f docker/Dockerfile.lambda` succeeded. The container ran with `--read-only --tmpfs /tmp` and was invoked through the runtime interface emulator with v2.0 events:
  - `/` returned 200.
  - `/healthz` without the origin header returned 403.
  - `POST /mcp` returned 401.
  - `/.well-known/oauth-protected-resource/mcp` returned 200.
  - `/readyz` returned 200.
  - The worker command override returned `{"jobs_run": 0}`.
- **Found while testing:** the ledger needs the plan catalog seeded, or `/v1/usage` returns 500 with "plan 'hatchling' is not seeded". **Deploy step:** run `python -m remediation seed-plans --env mvp --region us-east-1` once after the tables exist.

## Background work: what the scheduled task still needs

`worker.py`'s `run_forever` poll loop has nothing to run it on Lambda. Today, nothing claims submitted jobs, and the usage reaper and billing sweep never run. The entrypoint is ready but not wired:

- **Entrypoint:** `remediation.lambda_worker.handler(event: dict, context) -> {"jobs_run": int}`. It is the same image as the API, with `image_config.command = ["remediation.lambda_worker.handler"]`.
- **Each invocation** makes up to `event["max_jobs"]` calls to `Worker.run_once()`. The default comes from `WORKER_MAX_JOBS_PER_INVOCATION`, which defaults to 1. Each call:
  1. Reaps expired job leases.
  2. Calls `Service.reap_usage()`, which runs `BillingService.sweep()`. This happens every invocation, because `usage_reap_every=0`.
  3. Claims and runs one job.
- **Time budget:** it stops claiming when less than `WORKER_JOB_BUDGET_SECONDS` (default 300) remain. A job cut off by the timeout loses its lease and the queue retries it.
- **The later task still needs to add:**
  - `aws_lambda_function.worker`: timeout 900, memory 2048 or more, about 2–10 GB of ephemeral storage, and the same role. The role also needs `logs:*` on its own log group.
  - Its env: the API's env minus the OIDC/MCP/origin variables, plus `WORKER_*` and `LEASE_SECONDS`.
  - An `aws_scheduler_schedule` or EventBridge rule at `rate(1 minute)` with input `{"max_jobs": 1}`, plus `aws_lambda_permission` for `scheduler.amazonaws.com` or `events.amazonaws.com`. For lower latency, the alternative is an SQS trigger enqueued by `Service.submit`.
  - Optionally `reserved_concurrent_executions`, to cap parallel job runs.
- **Upstream advisory sync** (`Worker.maybe_sync`) is not covered. Its data dir would be Lambda's ephemeral `/tmp`. It needs its own design (a single-concurrency function per Task 48).

## Part B: Terraform (`infra/mvp/`)

- **`dynamodb.tf`:** the five `arachne-<arachne_env>-*` tables from the generated `infra/terraform/serverless/modules/data/tables.json`. Settings: on-demand, TTL, streams as the schema declares them, PITR, and deletion protection. No table existed anywhere in `infra/mvp` before, so the Lambda would have had nothing to talk to.
- **`lambda.tf`:**
  - ECR repo, with the lifecycle policy taken from the old `ecs.tf` (keep the last 10 images).
  - A repo policy that lets `lambda.amazonaws.com` pull, limited to `function:arachne-mvp-*`.
  - Log group with 14-day retention.
  - The role and the `aws_lambda_function.api` function: image, 1024 MB, 29 s timeout, x86_64. The env is listed below.
- **IAM is least privilege:**
  - **DynamoDB:** `GetItem`, `Query`, `PutItem`, `UpdateItem`, `DeleteItem` and `ConditionCheckItem` on the five table ARNs and `/index/*`. These are exactly the client calls in `store/dynamo_items.py`; transactions are authorised per item action. No Scan, Batch*, or table management.
  - **Secrets Manager:** `GetSecretValue` on the five app secret ARNs, `remediation/tenants/*` (per-tenant webhook secrets), and `github_token-??????` only when `enable_github_scm=true`.
  - **Logs:** `CreateLogStream` and `PutLogEvents` on its own log group.
  - **None:** no KMS, no S3. The blob store is not wired (`BLOB_BUCKET` is unset), and secrets use the AWS-managed key.
- **`apigw.tf`:** HTTP API with an `AWS_PROXY` integration (payload 2.0), a `$default` route, a `$default` stage with auto-deploy, and a throttle (20 rps, burst 50, configurable). The Lambda permission is scoped to this API.
- **`cloudfront.tf`:** one distribution with alias `arachne.withaadhi.com`, using the existing ACM cert. A precondition requires `region == us-east-1`.
  - **Default behavior:** goes to the Amplify branch host with `CachingDisabled`.
  - **Ordered behaviors** `/api/*`, `/auth/*`, `/v1/*`, `/webhooks/*`, `/mcp`, `/mcp/*`, `/.well-known/*`, `/app`, `/healthz` and `/readyz` go to the API Gateway origin. They use `CachingDisabled` and `AllViewerExceptHostHeader`, allow all methods, and send the `x-origin-verify` custom header.
  - `/app` goes to FastAPI so its server-side session gate applies.
  - `/metrics` is deliberately not exposed; it falls through to Amplify and returns 404.
- **`dns.tf`:** apex A and AAAA alias records pointing at CloudFront.
- **`cognito.tf`:** the callback, logout and MCP identifier URLs already used `local.public_url`, which now resolves to CloudFront. Only the comments changed. The old ALB reference was already gone.
- **`secrets.tf`:** new `origin_verify` secret (`random_password`, alphanumeric).
- **`variables.tf` and `outputs.tf`:**
  - New variables: `image_tag` (required, no default), `arachne_env`, `lambda_memory_mb`, `api_throttle_rate`, `api_throttle_burst`, `enable_github_scm`.
  - New outputs: `mcp_url`, `cloudfront_domain`, `ecr_repository_url`, `api_function_name`, `dynamodb_tables`.

**Origin hardening (review finding 1c, Medium):** the default execute-api endpoint is now disabled (`disable_execute_api_endpoint = true`). Before, a direct caller with no secret still invoked the Lambda and used up the shared stage throttle. API Gateway is now served on a **regional** custom domain named `var.domain_name`, the apex. It reuses the existing apex ACM cert from `dns.tf`, which works because the region is us-east-1. No DNS record points at it: the apex still aliases CloudFront.

CloudFront's API origin dials the regional target (`d-xxxx.execute-api…`) directly. The API behaviours now use `Managed-AllViewer`, so the viewer Host (the apex) is forwarded. CloudFront uses that Host for the origin's SNI and cert match, as the AWS docs describe. The `api_gateway_endpoint` output is removed.

- **Residual risk:** the regional target is still an internet endpoint. Anyone who learns the `d-xxxx` hostname and sends SNI/Host set to the apex reaches API Gateway. The endpoint is unpublished, not network-blocked. The Lambda's `x-origin-verify` check stays as defense in depth.
- **Fully closing it:** that needs a REST API with a resource policy or WAF.
- **Untested:** none of this has been checked live.

**Low finding 2:** the tenant `GetSecretValue` grant is narrowed to `remediation/tenants/*/github_webhook-??????`, the only purpose the code reads. The tenant segment has to stay a wildcard because tenants are created at runtime.

**Lambda env:**
- `PROFILE=prod`, `REMEDIATION_STORE=dynamodb`, `ARACHNE_ENV`, `SECRET_PROVIDER=aws`.
- Secret names: `ACCOUNT_SALT_SECRET`, `SESSION_STATE_KEY_SECRET`, `OIDC_CLIENT_SECRET_NAME`, `ORIGIN_VERIFY_SECRET_NAME`, all set to `arachne-mvp/*`. Setting them overrides the app's bare-name defaults.
- `BILLING_PROVIDER=none`.
- `PUBLIC_URL`, `OAUTH_AUDIENCE`, and the `OIDC_*` Cognito endpoints and web client id.
- `MCP_PUBLIC_URL`, `MCP_AUDIENCE`, `MCP_RESOURCE_SCOPE`.
- `LLM_PROVIDER=mock`, and `SCM` set to local or github.

**First apply is two-phase**, because Lambda rejects an image URI that does not exist yet:
1. `-target` the ECR repo, passing `-var image_tag=none` because the variable is required.
2. Build and push the image.
3. `apply -var image_tag=…`.

## Cost estimate (us-east-1, MVP traffic of roughly 100k requests/month)

| Item | Monthly |
|---|---|
| Lambda (1 GB × ~150 ms × 100k = 15k GB-s; free tier is 400k GB-s plus 1M requests) | $0 |
| API Gateway HTTP API ($1.00 per million) | ~$0.10 |
| CloudFront (always-free tier: 1 TB and 10M requests) plus the viewer-IP function (2M invocations free) | $0 |
| DynamoDB on-demand (pennies at this volume) plus PITR (~$0.20/GB, data is KBs) | <$0.50 |
| ECR (~350 MB compressed per image, up to 10 kept) | ~$0.35–1.00 |
| Secrets Manager (5 secrets × $0.40) | $2.00 |
| CloudWatch Logs (14-day retention) | <$0.50 |

**Total: about $3–4/month idle or light.** The existing pieces are about $2 of that. Cold starts on a container image are billed init time and add little at this scale.

## Not verifiable without a real AWS account

1. **Checked against AWS docs, not exercised live.** `Authorization` on GET reaches the origin: the CloudFront docs list "an origin request policy that forwards all viewer headers" as a way to forward it, and `AllViewerExceptHostHeader` forwards all viewer headers except `Host`. The CloudFront Function setting `x-viewer-ip` is standard `cloudfront-js-2.0`, but has not run on CloudFront.
2. **Item removed:** the `cloudfront-viewer-address` question no longer applies (the Function sets the IP header).
3. **Lambda pulling from ECR:** that Lambda's same-account pull works with the repo policy's `aws:sourceArn` condition. Lambda usually adds its own repo policy statement if it needs one.
4. **Amplify behind CloudFront:** that the Amplify origin answers correctly behind CloudFront using its own host. The repo still has to be pushed and connected, and an Amplify build still has to run. The note in `notes.md` says the branch has not been pushed yet.
5. **Cold start in real Lambda:** the real cold start (container pull plus init) at 1024 MB. Init took about 1.0–1.4 s in the emulator on a workstation.
6. **Live AWS calls:** DynamoDB, Secrets Manager and Cognito JWKS/userinfo calls with the real role. That covers IAM denials, and whether the account's Lambda concurrency quota is still the default for new accounts, which is 10.
7. **ACM and Route53:** ACM validation and apex alias propagation. These depend on the parent domain's NS delegation, as before.

## Concerns and follow-ups

- **Rate limiters are per process.** On Lambda that means per execution environment: N warm containers give N× the limit. The fix is the DynamoDB `rate_limits` port.
- **Job execution on Lambda.** Jobs run in `LocalProcessSandbox`, which runs npm and git in-process. The sandbox scrubs the environment, so Lambda's `AWS_*` credentials are not passed down, but there is no container isolation; Lambda cannot run Docker. Before running jobs from untrusted repos, decide on Fargate or CodeBuild for job execution.
- **Registry URL.** `REGISTRY_URL` defaults to `http://mirror:4873`, which does not exist on AWS. Scans and jobs that need registry metadata will fail until it points at a real registry or mirror. It is not set in Terraform because the right value is an owner decision.
- **Blob store not wired.** `BLOB_BUCKET` and `BLOB_KMS_KEY_ID` are unset, so job results too large for an item dead-letter (`OversizedResult`). The S3 bucket, CMK and S3/KMS grants are a follow-up.
- **No alarms.** No CloudWatch alarms or access logs on the API or CloudFront yet. These are cost-conscious omissions.
- **Duplicate UI files.** `/` and `/static/app.css` are served from Amplify, while FastAPI still has its own copies at the same paths, which is only reachable by going around CloudFront to the regional API Gateway target. Both come from the same files in the repo.
