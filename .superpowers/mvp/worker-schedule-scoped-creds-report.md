# Scheduled worker report (Part A only)

BASE: `4a8e7e88a8bed101633a1ff1c5726cfdbeb542fc` (branch `feature/accounts-billing-scm-ui`).

**Scope change:** the coordinator cut the scope mid-task because of the demo deadline.
- Only **Part A**, the scheduled worker, is committed.
- **Part B**, the per-job scoped build credentials, was built and then reverted at the coordinator's request.
  - The fix-job role keeps `JobTenantItems` and `JobUsageLedger`.
  - **Ruling 31 stays OPEN.**

Nothing was planned or applied, and no AWS API was called.

## What was built

### `remediation/lambda_worker.py`
- The handler takes `{"units": [...]}`. With no units it runs the tick, which is `reap_jobs` + `dispatch`.
- **Units:**
  - `reap_jobs`
  - `dispatch` (capacity check, then claim + StartBuild)
  - `usage_reaper`
  - `billing_sweep`
  - `finish_deletions` (the system sweep carried since Task 29)
  - `audit_anchor`
- **Failure isolation:** each unit runs in its own try/except, and the log line names only the exception type. After every unit has run, the handler raises `UnitsFailed`, so the Lambda Errors metric sees the failure. An unknown unit name counts as a failure.
- **Return value:** `{"units": {...}, "jobs_dispatched": n}`.
- **Audit anchor:** it returns `"skipped: no blob store"` while `BLOB_BUCKET` is unset, which is the case today.
- It still never executes a job.

### `service.reap_usage(sweep_billing=True)`
The new flag lets the billing sweep run as its own scheduled unit.

### `infra/mvp/worker.tf`
- **Function:** `aws_lambda_function.worker` (`arachne-mvp-dispatcher`).
  - Same image as the API, with command `remediation.lambda_worker.handler`.
  - Timeout 300 s, memory `var.lambda_memory_mb`.
  - `reserved_concurrent_executions = var.worker_reserved_concurrency` (default 1).
- **Async invoke config:** 0 retries on failure, and a maximum event age of 600 s.
- **EventBridge Scheduler:** one invoke role, scoped to `lambda:InvokeFunction` on the worker. The schedules are below.

| Schedule | When | Units |
|---|---|---|
| `tick` | `rate(1 minute)` | `reap_jobs` + `dispatch` |
| `reaper` | `rate(10 minutes)` | `usage_reaper` |
| `billing` | hourly at :15 | `billing_sweep` |
| `deletions` | `rate(30 minutes)` | `finish_deletions` |
| `anchor` | hourly at :05 | `audit_anchor` |

- **Role:** the existing `aws_iam_role.dispatcher` from `codebuild.tf`, unchanged. It is broad: the 6 item actions on every table and index. I did write a least-privilege role traced from the units' calls, but reverted it with Part B: its LeadingKeys-on-index behaviour is unverified, and I did not want to risk the demo on it.
- **Reserved concurrency 1** serialises the dispatcher's racy capacity-then-StartBuild check. The sweeps do not depend on it: their conditional writes guard them (`worker.tf` header).

## Tests
- `tests/test_worker_schedule.py`, 7 tests:
  - every unit does real work: an expired lease, dispatch including dead-letter on a failed StartBuild, a stale reservation, an expired plan, an interrupted deletion with a session and a PAT, and the anchor;
  - a failing unit does not stop the others;
  - the anchor is skipped with no blob store, and the billing sweep is skipped with no billing;
  - the default event is the tick;
  - the Terraform schedules cover every unit exactly once, with concurrency and retries pinned;
  - the worker never executes a job.
- Existing worker tests were updated deliberately for the new return shape. The tick now reaps only job leases; the usage reap moved to its own unit.
- **Mutation check:** narrowing the per-unit `except` made the isolation test fail.
- Full suite, ruff and bandit: see the commit message.

## First-deploy checklist
1. **State.** Make sure the backend from `versions.tf` exists, or run with local state.
2. **ECR.** `terraform apply -target=aws_ecr_repository.app -target=aws_ecr_repository.job_runner -target=aws_ecr_repository.toolchains -var image_tag=none`
3. **Images.** Build and push:
   - `docker/Dockerfile.lambda` to `app:<tag>`;
   - `docker/Dockerfile.codebuild` to `job-runner:<tag>`;
   - the toolchains to `toolchains:<t>-v1`.
4. **Apply.** `terraform apply -var image_tag=<tag>`.
   - **Quota check first:** if the account's Lambda concurrency quota is 10, reserving 1 fails at apply. Either raise the quota or set `-var worker_reserved_concurrency=-1`.
5. **Seed the plans.** `python -m remediation seed-plans --env mvp --region us-east-1`.
6. **Smoke test:**
   - invoke `arachne-mvp-dispatcher` with `{"units":["reap_jobs"]}` and expect `{"units":{"reap_jobs":0},...}`;
   - submit a job, then confirm a CodeBuild build starts within about 1 minute;
   - check CloudWatch `/aws/lambda/arachne-mvp-dispatcher` for `worker pass` lines and no `worker unit failed`.

## Unverified without live AWS
- Scheduler's async invocation of Lambda, and how a throttled tick behaves under reserved concurrency 1.
- The IAM grants against real DynamoDB.
- The cold-start time of the worker image.
- Everything listed as unverified in `codebuild-dispatcher-report.md`, for example dockerd under CodeBuild.

## Still open
- **Ruling 31:** not closed, Part B was reverted. The design is ready to redo:
  - an SSM SecureString named after the lease owner;
  - build role limited to Get/Delete with no listing;
  - `JobPinnedStore`;
  - a timing budget of 10 + 40 min queue and build inside the 60 min session.
- **Audit anchor:** needs `BLOB_BUCKET` plus an S3 Object Lock bucket and CMK. That is an owner decision.
- **Least-privilege worker role:** not done.
- **Pre-auth role question:** not needed by this task, left as noted.
