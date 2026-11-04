# Remediation platform: autonomous dependency-vulnerability fixing with evidence

An orchestrated pipeline of specialised agents (planner, resolver, patcher, fixer, validator, PR-writer) that finds vulnerable
dependencies in a repo, picks a **verified lowest-safe patched version deterministically**, applies it, runs five validation gates,
and opens a PR with an evidence bundle after a human approves. Capabilities are also exposed as MCP tools. GitHub only; pip and npm.

> Status: production-*shaped* and tested locally against seeded repos with a mock LLM. It has **not** been deployed, run against real
> GitHub, a real IdP, a real LLM, or real customer repos. See [Limitations](#limitations-and-unverified-assumptions).

## Quick start (one command, local, mock LLM, no cloud)

```bash
make setup && make demo        # needs python3.13, node 22 (npm), no network after setup except pip install
```
Runs the whole pipeline on the 5 seeded repos through a hermetic registry mirror and prints outcomes; evidence bundles go to `.work/demo/`.
Other targets: `make test`, `make eval`, `make sast`, `make audit`, `make sbom`, `sh scripts/gen_dev_secrets.sh && make up` (compose stack).

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    FDE[FDE Workbench UI] -->|OAuth bearer| API
    AGENT[MCP client] -->|OAuth bearer, aud=MCP| MCP
    GH[GitHub webhooks] -->|HMAC-signed| API
  end
  API[API / Workbench] --> PG[(Postgres: RLS per tenant, queue, approvals, hash-chained audit)]
  MCP[MCP server: find_affected, propose_version, run_evidence, open_pr] --> PG
  PG --> W[Worker: claim w/ per-tenant cap, lease, retries]
  W --> PIPE
  subgraph PIPE[Orchestrated pipeline - orchestrator holds all credentials]
    P[planner] --> R[resolver: lowest safe version + cooldown/provenance] --> PA[patcher: manifest + lockfile]
    PA --> V{validator gates}
    V -- residual breakage --> F[fixer agent: LLM, NO tools] --> EG[EditGate: deterministic] --> V
    V --> PW[PR-writer: evidence bundle]
  end
  PIPE -. runs repo code only in .-> SB[[Sandbox: no cloud/git creds, egress = registry mirror]]
  KB[(enterprise-security-kb: vuln DB, packs, policy)] --> PIPE
  PW --> APPROVE{{human approval}} --> SCM[SCM adapter: GitHub / local] 
```

Gates (each labelled `pass | fail | unverifiable | needs_approval | error | skipped`; a crashing gate becomes `error`, never an exception):
1. **clean_room_reinstall** - delete venv/node_modules, reinstall from the lockfile via the mirror.
2. **independent_rescan** - the fix is driven by manifest/lock declarations; the rescan matches the *installed inventory* (`pip list` / `npm ls`) instead.
3. **build**.
4. **test_delta** - baseline vs after, by test name: fails on lost/deleted tests, newly skipped, count drop, or modified test files. Red/absent baseline = `unverifiable`
   (but tests that break despite a red baseline still `fail`).
5. **policy** - no new vulnerable version anywhere in the installed tree; package-age cooldown; optional provenance requirement.
Plus: major-version bumps stop at `needs_approval` before anything is patched.

Outcomes: `verified`, `failed`, `unverifiable`, `needs_approval`, `no_fix_available` (explicit "no fix known", never null), `nothing_to_fix`.
Confidence label: high (dependency-only), medium (approved major), **low** (LLM touched first-party code), low (unverifiable).

## Repository layout

| Path | Contents |
|---|---|
| `enterprise-security-kb/` | `vulndb/` (golden OSV set, fixture advisories, KEV/EPSS join CSVs, SOURCES.md licences), `packs/` (Agent-Skills-style SKILL.md + data.yaml), `policy/`, `lessons-learned.md` |
| `remediation-framework/src/remediation/` | pipeline, gates, resolver, ecosystems (pip, npm; Maven/Rust/PHP stubs), agents (LLM interface, fixer + EditGate), sandbox, SCM adapters, DB/queue, auth, API+UI, MCP, eval harness |
| `remediation-framework/fixtures/` | 5 seeded repos + fictional packages served by a hermetic mirror |
| `remediation-framework/migrations/` | Alembic migrations (Postgres) |
| `remediation-framework/evals/` | generated `report.md` / `results.json` |
| `infra/terraform/` | AWS IaC (validated only, never applied) |
| `docker/`, `.github/workflows/ci.yml`, `scripts/` | images, compose, CI, deploy/bootstrap scripts |
| `DEPLOY.md`, `RUNBOOK.md` | deploy review procedure; operations |

## Data
Matching is **ecosystem + package name** (PyPI names PEP 503-normalised), never CPE. Golden set: 45 records from the GitHub Advisory Database
(CC-BY-4.0) fetched through OSV and stored with attribution. Each row is a curator assertion (version, CVE, expected fixed version) that was
cross-checked against the live record *with this repo's own matcher*; 5 disagreeing rows were dropped (`golden_rejects.json`), and the cross-check
exposed a real matcher bug (fixed, regression-tested). **This is cross-checked, not human-reviewed** - treat it as such. Chainguard (CC-BY-NC-ND)
and Ubuntu (CC-BY-SA) are refused by the store. KEV/EPSS are separate join tables with **sample rows only**, not a refreshed feed.
Providers are pluggable; `OSVLiveProvider` (optional, `OSV_LIVE=1`) admits only GHSA ids.

## Security model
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
  (read-only, caps dropped, mirror-only network) whose argv is unit-tested; **running jobs inside it end-to-end is not tested here**. Git credentials stay with the orchestrator, which pushes only the reviewed file map.
- **Webhooks**: HMAC-SHA256 over the raw body, per-tenant secret, constant-time compare, delivery-id replay protection stored in Postgres.
- **Audit**: append-only table (triggers block UPDATE/DELETE/TRUNCATE; app role can only call `audit_append`), hash chain verified by `audit_verify()`; IaC adds CloudTrail + S3 Object Lock.
- **Supply chain of this repo**: `requirements.lock` fully pinned; CycloneDX SBOM (`make sbom`); CI runs bandit (SAST), pip-audit (dependency scan), ruff, tests.

## Evaluation
`make eval` -> `remediation-framework/evals/report.md` (plain bump vs resolver vs resolver+agent, with/without pack, per gate). The LLM there is the **MockLLM**,
so agent/pack rows demonstrate plumbing and the effect of pack *facts*, not real-model quality. See the report for the current numbers; they are for a 5-repo toy set.

## Limitations and unverified assumptions
- **Rust and PHP**: stubs only, untested, no evidence agents handle them. **Maven**: data-only (1 golden record), no resolver/adapter. **Poetry**: not implemented (pip `==` pins only; no hashes).
- **LLM patching of first-party code is low-confidence** and always labelled so; the mock demonstrates the mechanism, not that a real model fixes real breakage.
  `AnthropicLLM` and `BedrockLLM` exist behind the interface; Anthropic's request shape is unit-tested with a mock transport, **Bedrock and live calls were never run**.
- **Never run**: real GitHub (adapter tested only against mocked HTTP), real IdP/JWKS fetch (tests use static JWKS; `PyJWKClient` path unexercised), the Docker sandbox run, the compose stack
  (`docker-compose config` validates and the image builds and imports its modules with `--network none`; the stack itself was never started; the image ships Node 18 from Debian while tests ran on Node 22), the PKCE login in the UI (the UI takes a pasted bearer token; no OIDC login flow is implemented), AWS (validated with `terraform validate` only).
- Fixture packages are fictional; real registries have transitive graphs, native builds, post-install scripts (disabled via `--ignore-scripts`) and flaky tests that the 5 repos do not exercise.
- Vendor benchmark numbers (e.g. "plain bump solves ~47% of upgrade tasks", "builds green ~93%") are **not claims about this system**; this repo's numbers come only from its own eval.
- Step Functions semaphore can leak a slot if an execution is killed between Acquire and Release; a reconciler is not built. The API has no app-level rate limit (API Gateway throttles in IaC).
- Terraform uses deprecated inline IAM `inline_policy` blocks; RDS/VPC are minimal; the SQS->Pipe->SFN message contract (`tenant_id`, `job_id`) is not wired to the Postgres worker (the AWS path would need the sandbox container to call back; only the Postgres-queue path is tested).
- Open Knowledge Format is not built around; `packs.export_okf` is a trivial exporter only.
- No pagination, no per-user RBAC beyond scopes, no UI e2e browser test.
