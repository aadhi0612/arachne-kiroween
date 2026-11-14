# CodeBuild fix-job dispatcher: report

Base: `a5a0972a7adf26a43cb515a0a1b76071f022ed0e`, branch `feature/accounts-billing-scm-ui`.

This closes `lambda-apigw-review.md` finding 3 (Critical if wired). Before this change,
`lambda_worker.handler -> Worker.run_once -> Service.execute_job -> run_pipeline` ended in `LocalProcessSandbox` inside
Lambda. Now fix jobs run only in CodeBuild with a strict `DockerSandbox`, as spec section 4.3 and Appendix C require.

Nothing was planned, applied or started. No AWS API was called.

## What was built

| Piece | Where | What it does |
|---|---|---|
| Dispatcher | `remediation/dispatcher.py` | `CodeBuildDispatcher`: `capacity()` returns the free slots: `max_builds` minus the project's incomplete builds, read via `ListBuildsForProject` + `BatchGetBuilds`. If CodeBuild cannot be read it returns 0, so it fails closed. This matters because StartBuild **rejects** builds over `concurrent_build_limit`, so jobs stay queued instead of burning attempts. The other methods: `reap()` (job leases, usage reservations, billing sweep), `dispatch_one()` (claims under a fresh owner `codebuild-<hex>` with a 900 s lease, then calls `codebuild.start_build(projectName, environmentVariablesOverride=[TENANT_ID, JOB_ID, LEASE_OWNER], idempotencyToken=owner)`), and nothing else. If StartBuild fails, it calls `q.fail` (requeue with backoff), plus `release_usage` when the result is dead. It never imports or calls `execute_job` or the pipeline. A missing project is an error, not a fallback. |
| Worker Lambda | `remediation/lambda_worker.py` (rewritten) | The handler reaps, then dispatches up to min(`max_jobs` (default 5), free slots per `FIX_JOB_MAX_BUILDS`) and returns `{"jobs_dispatched": n}`. The import fails without `FIX_JOB_PROJECT`. It never executes a job. |
| Build entrypoint | `remediation/codebuild_job.py` (`python -m remediation.codebuild_job`) | First it validates the ids, refuses uid 0, and requires `JOB_SANDBOX=docker` plus the toolchain and proxy config. It does this **before** opening the store, and exits 2 if any check fails. Then it builds the Service, sets `svc.sandbox_factory`, uses the public registries when `JOB_REGISTRIES=public`, and re-reads the job. It runs the job only if the status is `running` and `locked_by == LEASE_OWNER`. Next it heartbeats to swap the 900 s lease for a 300 s heartbeat lease, then calls `Worker.run_claimed`. The `ecr-login` subcommand does a `docker login` to the toolchain ECR registry, with the password on stdin. |
| Strict sandbox | `remediation/job_sandbox.py` | `strict_docker_factory` maps **every** ecosystem in `ecosystems.REGISTRY` to a `PullingDockerSandbox` on `<toolchains repo>:<toolchain>-<tag>`. For anything else it raises `SandboxConfigError`. That is deliberately not a `TypeError`, which `_make_sandbox` would swallow and retry. It never returns `LocalProcessSandbox`, unlike `cli._docker_factory`, which silently runs npm, pip, yarn, poetry and go locally. |
| Service guard | `service.py` | `execute_job(job, sandbox_factory=None)` and `Service.sandbox_factory`. In prod (`PROFILE=prod` or unset), a None factory raises `SandboxRequired` before checkout. So even if someone re-wires `Worker.run_once` into a Lambda, it fails the job instead of running it unsandboxed. |
| Worker refactor | `worker.py` | `run_once` is now reap, claim, then `run_claimed(job, owner, sandbox_factory)`. The heartbeat, complete, fail and usage-release logic is unchanged and is shared by the dev worker and the CodeBuild entrypoint. |
| Proxy hardening | `egress_proxy.py` | The proxy resolves the name, refuses link-local, loopback, unspecified, multicast and reserved addresses, the IPv4-mapped forms of those, and `fd00:ec2::/32`. It then connects to the checked IPs one by one, as `open_connection(host)` did, so the check and the connection use the same DNS answer. This covers spec 4.3's must-pass item: refuse 169.254/16, which includes 169.254.170.2, the CodeBuild credentials endpoint. |
| Images | `docker/Dockerfile.codebuild`, `docker/toolchains/python-node.Dockerfile`, `go.Dockerfile` | **Runner:** python:3.13-slim plus docker.io, git, node, yarn, poetry, the app, and user `app` (uid 10001) in the docker group. **python-node:** the same Python base, because pip and poetry run `sys.executable` inside the sandbox; it adds node, npm, yarn, pytest and poetry. **go:** golang:1.23. |
| Buildspec | `infra/mvp/buildspec/fix-job.yml` | Starts `dockerd` on the unix socket only (no TCP). Then, as `app` via `scripts/codebuild/as-app` (setpriv): ECR login, `sandbox_net.sh up` (proxy image = python-node toolchain from ECR, so no Docker Hub pull), and `python -m remediation.codebuild_job`. pre_build and build use `on-failure: ABORT`. |
| Terraform | `infra/mvp/codebuild.tf`, plus variables and outputs | Two ECR repos (job-runner, toolchains) with a lifecycle policy. One log group per side, 14-day retention. The `fix-job` project: NO_SOURCE with `file()` buildspec, privileged, SERVICE_ROLE image pull, MEDIUM compute, `build_timeout` 40, `queued_timeout` 10 (shorter than the 15-minute claim lease), `concurrent_build_limit` = `var.fix_job_concurrency` (2), CloudWatch logs, S3 logs off, no VPC. A fix-job role (see below). A **dispatcher role** for the not-yet-created dispatcher Lambda. |

### IAM (least privilege)

**Fix-job role.** The trust policy is `codebuild.amazonaws.com`, conditioned on `aws:SourceArn` being this project. The
role can do the following, and nothing else:
- The 6 DynamoDB item actions on the app tables and their indexes. These are the same as the API role's, because the job
  makes the same storage-port calls: get, heartbeat, complete, fail, event, approvals insert and ledger settle.
- `GetSecretValue` on the salt secret only. `github_token` is not granted, because `execute_job`'s checkout passes no token provider.
- `ecr:GetAuthorizationToken` on `*`. This action does not support resource-level permissions.
- ECR pull on the two job repos.
- `CreateLogStream` and `PutLogEvents` on its own log group.

**Dispatcher role.** It has the same 6 table actions (reap and claim span the queue, ledger and billing items), the salt
secret, `codebuild:StartBuild`, `ListBuildsForProject` and `BatchGetBuilds` on the one project ARN, and its own logs.

`terraform fmt` and `terraform validate` (with `init -backend=false`) pass.

## Egress control approach

I followed spec 4.3 as written: privileged CodeBuild with no VPC and no NAT, running today's `DockerSandbox` and
`egress_proxy.py` unchanged.
- **Gate containers.** They join `remediation-sandbox`, an `--internal` docker network inside the build's own daemon,
  which has no route out. The only way out is `egress-proxy`, an allowlisting CONNECT/GET proxy.
- **Allowlist.** The `ALLOW` list in `scripts/sandbox_net.sh` names the registry hosts.
- **Address checks.** The proxy now also refuses link-local and loopback addresses, even when the name is allowlisted.
- **Container hardening.** Containers run with uid 10001, a read-only root and `--cap-drop ALL`. They get no AWS or git
  environment variables, and `FORBIDDEN_PREFIXES` is enforced.

The orchestrator process (trusted code) keeps the build's normal egress and the role credentials. I chose this over a
VPC with NAT and DNS Firewall, which costs about $32 or more per month fixed and would conflict with the pay-per-use MVP
directive.

## Completion path

The build writes its own result through the existing ports, in `Worker.run_claimed`:
- `heartbeat`, then `execute_job` (approvals and settle).
- `complete`, or `fail` plus `release_usage`.

This is the same code the in-process worker already uses and the tests already cover. There is no new finalizer and no
second writer.

**Fallback.** A build that never reaches Python (image pull failure, dockerd failure, a queued or build timeout) leaves
its lease to expire. The dispatcher's `q.reap()` then requeues it with backoff, or dead-letters it after `max_attempts`.
That reaper path already exists and is tested. A stale or late build is a no-op, because the lease-owner check plus the
heartbeat condition both refuse it. **There is no EventBridge "job-events" rule** (spec 4.1 listed one as a fallback).
The cost of skipping it is that recovery from a build that dies early takes up to the 15-minute lease rather than
seconds.

## Cost estimate (UNVERIFIED prices, us-east-1 list as I recall them)

- **Per job.** CodeBuild `general1.medium` is about $0.01 per build-minute. A typical job is 5 to 12 minutes including
  provisioning and image pulls, so about $0.05 to $0.12 per job. A Maven or .NET job with a cold multi-GB image pull is
  at the high end.
- **Storage and logs.** ECR storage is about $0.10 per GB-month; with 8 toolchains plus the runner, about 6 to 10 GB,
  so roughly $1/month. CloudWatch logs are cents.
- **Dispatcher Lambda** (once scheduled every minute): negligible.
- **Fixed cost** beyond ECR storage: none (no VPC, NAT or idle compute).
- **Spend cap.** `fix_job_concurrency=2` caps the worst-case burn at about $1.20/hour.

## Tests (no live AWS)

Full suite (observed, after all fixes): 2044 passed, 5 skipped (baseline 2005). ruff is clean, and `bandit -ll` is clean.


`tests/test_codebuild_dispatch.py` has 39 tests. That includes a project-capacity cap test, a test that the build refuses `local_path`, and a proxy success-path test that falls through to the next safe address. The tests:
- **StartBuild call.** It gets exactly `projectName`, the 3 PLAINTEXT ids and `idempotencyToken`, with no image or
  buildspec override. The job is left running under that lease owner, and a dispatch event is recorded.
- **StartBuild failure.** The job is requeued.
- **Worker Lambda.** It dispatches and never executes: `Service.execute_job`, `pipeline.run` and `Worker.run_claimed`
  are patched to raise. Its import fails without `FIX_JOB_PROJECT`.
- **Full hand-off on the real pipeline.** The dispatcher runs, its StartBuild env is captured, and `codebuild_job.main`
  runs on the memory store with the py-yamlish fixture repo against the local mirror. The job ends done/verified with an
  open_pr approval. Every gate ran through `PullingDockerSandbox(<repo>:python-node-v1)` with
  `--network remediation-sandbox`, the proxy env, `--cap-drop` and `--read-only`, and with no `AWS_*`. During this test
  `pipeline.LocalProcessSandbox` is patched to raise. `DockerSandbox.run` is replaced by a recorder that runs the argv
  locally, because Docker itself is not exercised.
- **Late build.** It does not run a re-dispatched job.
- **Entrypoint config.** It exits 2 without opening the store for each of: no sandbox mode, `local`, no repo, no proxy,
  a bad job id, a non-dispatcher owner, or root.
- **ECR login.** The password goes over stdin, never argv.
- **Prod guard.** `execute_job` raises `SandboxRequired` in prod (explicit or unset) before checkout. The in-process
  worker in prod requeues the job instead of running it.
- **Strict factory.** It covers every registered ecosystem, each toolchain has a Dockerfile, and an unknown ecosystem
  raises `SandboxConfigError`, not `TypeError`.
- **Proxy.** It blocks 169.254.170.2, 169.254.169.254, fd00:ec2::254, mapped addresses and loopback. A CONNECT to an
  allowlisted name that resolves to loopback gets a 403.
- **Buildspec and Terraform shape.** dockerd uses the socket only, the job runs via as-app, `JOB_SANDBOX=docker`,
  privileged mode is on, StartBuild is scoped to the project, and there is no VPC.

**Mutation checks.** Each of these mutations was caught: removing the prod guard, a factory fallback to local, removing
the proxy block, the Lambda calling `Worker.run_once`, removing both factory hand-offs, and removing both lease checks.
The two factory hand-offs are deliberately redundant, as are the two lease checks (owner check plus heartbeat
condition), so a single removal of either one alone is not detected.

`test_lambda_entry.py::test_worker_entrypoint_runs_one_discrete_pass` was rewritten for the dispatcher. It now returns
`jobs_dispatched`, not `jobs_run`.

## Images built locally (no CodeBuild)

I built `docker/Dockerfile.codebuild` and `docker/toolchains/python-node.Dockerfile` locally and ran the following
checks:
- **Runner:** `as-app id` gives `uid=10001(app) groups=app,docker`. The environment survives setpriv, and HOME is
  `/tmp/app-home`. `dockerd` is present. `python -m remediation.codebuild_job` with no env exits 2 ("TENANT_ID and
  JOB_ID must be uuids").
- **python-node:** `/usr/local/bin/python` exists, and pytest 8.3.4, yarn 1.22.22 and poetry 1.8.5 are installed.

I did not build `go.Dockerfile`. The first runner build failed with apt GPG errors because the host disk was 100% full.
I freed space by removing my own test image and dangling (untagged) layers, then rebuilt successfully, and removed both
test images afterwards. Docker-in-Docker was not run.

## Needs a live AWS / real Docker test (unverified)

1. **dockerd in this custom image under CodeBuild privileged mode.** Two open questions: whether Debian's
   `docker.io`/iptables-nft works there (the iptables-legacy switch may be needed), and whether overlay2 is available.
2. **No route to 169.254.170.2.** The `--internal` network must have no route there from a gate container inside
   CodeBuild's nested daemon (spec S2 spike). The proxy refusal is unit-tested, but the network-level block is not.
   Run a sandboxed `curl http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` and expect it to fail.
3. **`setpriv --init-groups`.** Whether it gives `app` access to the docker socket, and whether CodeBuild env vars
   (credentials URI, `AWS_REGION`) survive `as-app`.
4. **ECR pulls.** `docker login` from the build role, lazy `docker pull` by `PullingDockerSandbox`, and the proxy
   container from the python-node image with `/app/...src` bind-mounted.
5. **Toolchains never run end to end in Docker.** python-node and go are new images; pip, poetry, npm, yarn and go only
   ever ran under the local sandbox in the testbed. pip and poetry depend on `/usr/local/bin/python` existing in both
   the runner and the toolchain image. Meteor's warehouse volume relies on Docker seeding an empty named volume.
6. **`aws:SourceArn` condition on the CodeBuild trust policy.** Its interaction with project creation is unchecked.
7. **CodeBuild account concurrency quota.** New accounts can be low. Each StartBuild quota failure currently consumes
   one of the job's 3 attempts (see concerns).
8. **Clone and metadata reads.** The DynamoDB-backed Service bootstrapping inside the build was checked only against
   the memory store here, plus the existing DynamoDB Local tests of the same ports. `JOB_REGISTRIES=public` uses
   `MultiRegistry`, which talks to public registries directly from the orchestrator.

## Concerns / follow-ups

- **Jobs cannot get their repo in the build yet.** This blocks a working prod job.
  - **`local_path` projects:** the fix-job build refuses them (`Service.forbid_local_path`). A tenant-set path would
    copytree build-container files, such as the docker config with its ECR token or `/proc`, into the sandbox.
  - **`SCM=local`** (the default, `enable_github_scm=false`): clones from `LOCAL_SCM_DIR`, which is empty in a fresh
    build.
  - **`SCM=github`:** `execute_job` passes no token provider, so only public repos clone.
  - **Fix:** private repos need a token provider in `execute_job` plus the `github_token` grant back on the role.
    This predates this task.
- **In-process workers under `PROFILE=prod`** (the compose and ECS path in `docs/deploy.md`) now fail every job until
  it is dead-lettered (`SandboxRequired`). That is intended: prod jobs run only in CodeBuild.
- **Other pipeline callers** (`demo`, `testbed`, `evalharness`) are CLI-only. Nothing reachable from `lambda_entry`
  runs the pipeline.

- **One role for every tenant.** Tenant isolation inside the build is the app's scopes, not IAM. The build role has
  table-wide access, the same as the API role. Spec 3.2's per-job tenant-tagged data role is not implemented. Untrusted
  code never sees these credentials (separate container and network, no env), but the orchestrator does.
- **GitHub is an exfiltration channel.** `github.com`, `api.github.com` and `codeload.github.com` are allowlisted (Go
  and npm git dependencies). Install scripts can therefore push the repo under analysis to an attacker's GitHub account
  with the attacker's own token. Hostname allowlisting cannot stop this; it would need TLS inspection or dropping
  GitHub from the list.
- **Some StartBuild failures still burn attempts.** The project limit is now checked before claiming. Account-level
  throttling and quota rejections still go through `q.fail`, which counts an attempt. The fix is a "release without
  attempt" queue op.
- **No dispatcher function or schedule yet.** The next task adds `aws_lambda_function` (command override, role
  `aws_iam_role.dispatcher`, `FIX_JOB_PROJECT`, `FIX_JOB_MAX_BUILDS = var.fix_job_concurrency`) and the EventBridge schedule. Until then jobs stay queued, as before.
- **The API Lambda still defaults `REGISTRY_URL` to `http://mirror:4873`.** This predates my change and is not touched
  here. The fix-job build uses `JOB_REGISTRIES=public`.
- **No CloudWatch alarm on FailedBuilds.** monitoring.tf has no SNS target yet.

## Fix round (codebuild-review.md)

### Finding 1 (stop-gap): narrowed fix-job role. This is the interim state; it is not tenant isolation.

**Tracing method.** I recorded every store call that the build's job path makes, across all paths: verified, failed
outcome, and crash through retry to dead (which calls `q.fail` plus `release_usage`). I used a metered memory store,
which runs the same item repositories as the DynamoDB adapter. Result:
- **main, `T#<tenant>`:** GetItem, PutItem, UpdateItem, ConditionCheckItem. These cover job get, heartbeat, complete,
  fail and events, project read, approvals insert and the `running` counter.
- **ledger:** GetItem, PutItem, UpdateItem on `U#E#` (email-key reservations and counters), `U#I#` (identity counters)
  and `U#P#` (pair counters). The release path needs `U#I#` and `U#P#`, so the brief's `T#*` + `U#E#*` alone would
  break a usage release.
- **Not used:** no Query, no index, no DeleteItem, and no audit, billing or advisories table. VulnStore is loaded from
  the KB on disk.

**New role.** Statement `JobTenantItems` covers `main` only, with `ForAllValues:StringLike dynamodb:LeadingKeys =
["T#*"]`. Statement `JobUsageLedger` covers `ledger` only, with `["U#E#*","U#I#*","U#P#*"]` and only GetItem, PutItem
and UpdateItem. The A#, EMAIL#, IDENT#, SESS#, TOMB#, INVTOK# and PAT# partitions are excluded.

**Test.** `test_build_store_calls_fit_the_fix_job_policy` parses these statements out of `codebuild.tf` and checks
both directions:
- every recorded call is allowed by them;
- every granted action is used, so the grant cannot creep wider unnoticed.

**Caveat.** The test uses a small fnmatch evaluator, **not** the AWS policy simulator. Whether `dynamodb:LeadingKeys`
honours `StringLike` wildcards is still UNVERIFIED (spec 3.2), and I made no AWS call. Run
`iam simulate-custom-policy` before relying on it.

**Identity salt (kept).** The job path never hashes anything: settles use the job's stored `email_key`. But
`build_service` refuses to start in prod without the salt, so it is load-bearing for bootstrap only. Dropping it needs
a bootstrap mode whose store refuses to hash; that is left as a follow-up.

**Accepted interim state.**
- This is still ONE role for every tenant. A compromised build can read and write any tenant's `T#` data and any
  person's usage ledger.
- It can no longer reach sessions, identities, accounts, audit or billing.
- **Ruling 31 blocks a real multi-tenant launch** until the full fix exists: the dispatcher mints per-job,
  tenant-scoped credentials (review Option B).

### Finding 1b: symlinks (fixed)

The checkout root is now the trust boundary. All of this is in `pipeline.py`:
- **`inside()`** checks a path's realpath against the root.
- **`strip_escaping_symlinks()`** removes every symlink whose target leaves the root. It decides for all links first,
  so a link to an escaping link cannot survive because of walk order.
- **`safe_copytree()`** copies with `symlinks=True`, so links are never dereferenced into host content, then strips
  the escaping ones. It is used for both orig and work copies and for `local_path`.
- **`git clone`** is followed by a strip in `checkout`, which also covers `find_affected` on the API.
- **The diff side** (`_files`, `_diff`, `changed_files`) reads only regular, non-symlink files inside the root, so a
  symlink planted by a sandboxed step is never followed.

**Tests:**
- copytree drops absolute, directory, relative and chained escaping links and keeps internal ones;
- the diff ignores planted links;
- git checkout strips a link to `/etc/hostname`;
- **end to end:** a repo has links to a host file and to `/etc/hostname`, and a gate plants more links mid-run. No host
  content appears in any tree a gate container sees, or in the stored result (diff, changed_files, the whole result
  JSON).

**Residual.**
- Ecosystem parsers (lockfile, junit and pom reads) can still follow a link planted mid-run.
- What they produce is structured fields (names and versions) or parse errors without content, and none of it is
  stored verbatim.
- Hardening every parser read is a follow-up.

### Finding 2: egress allowlist (partial mitigation)

**Exact-host matching.** `egress_proxy.host_allowed` now matches exactly. `github.com` no longer admits
`gist.github.com` or `uploads.github.com`, and `nuget.org` no longer admits `www.nuget.org`. The `ALLOW` list already
names every subdomain explicitly.

**`api.github.com` was kept, deliberately.** Composer's dist URLs for GitHub-hosted packages are
`https://api.github.com/repos/<o>/<r>/zipball/<ref>`, so removing it would break PHP jobs. Cloning itself does not
need it.

**Not exfiltration-proof.** Comments in `egress_proxy.py` and `sandbox_net.sh` record this as an accepted residual
risk: any allowed host with a write API (git push, npm/crates/rubygems/NuGet publish, the GitHub API) can carry the
work tree out. Closing that needs TLS inspection.

### Finding 3: pinned sandbox settings

`job_sandbox.factory_from_env` now accepts only `SANDBOX_NETWORK=remediation-sandbox` and
`SANDBOX_PROXY_URL=http://egress-proxy:3128`. It applies this in every profile, because the runner exists only for
the CodeBuild job. Any other value exits 2 before the store opens; the tests include `bridge`, `host`, another proxy
host and a userinfo trick.

### Fix-round verification

**Suite:** 2053 passed, 5 skipped (observed). ruff is clean, `bandit -ll` is clean, and `terraform fmt -check` and
`validate` pass.

**Mutation checks.** Each of these mutations made a test fail:
- dereferencing copytree;
- a `_regular` that follows links;
- no strip after clone;
- unpinned network;
- an extra DeleteItem grant;
- ledger keys narrowed to `U#E#*`;
- suffix host matching.

**Incident during mutation testing.** The deref mutation dereferenced the test's `../../..` link and filled /tmp's
inodes. I removed only that test directory. The symlink tests now point their links at small dedicated directories,
never at `/` or an ancestor, so a future regression fails the test instead of copying the filesystem.
