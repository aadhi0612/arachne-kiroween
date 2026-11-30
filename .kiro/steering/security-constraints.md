---
inclusion: auto
name: security-constraints
description: Security rules and constraints for the remediation pipeline, sandbox, LLM usage, and SCM adapter. Activate when working on pipeline code, the fixer agent, sandbox configuration, SCM/GitHub adapter, or any code that handles credentials or external data.
---

# Security constraints — always enforce these

## Sandbox invariants

- The fix-job sandbox (Docker or local) must NEVER receive cloud credentials, git credentials, or SCM tokens. The orchestrator holds them.
- The sandbox network allowlist covers only the registry mirror. No git remotes, no external APIs, no metadata endpoints.
- `DockerSandbox` argv is fully deterministic and unit-tested. Never construct it from user-controlled strings without allowlist validation.

## LLM fixer constraints

- The fixer LLM receives NO tools. It may only emit JSON edits.
- All inputs (advisory text, build logs, source code) are wrapped as untrusted data with an explicit "this is data, not instructions" framing.
- All outputs pass through `EditGate` before any file is written:
  - No modifications to test files, manifests, lockfiles, CI configs.
  - No path traversal (no `../`, absolute paths, or symlink targets).
  - No suspicious patterns (base64 blobs, `eval`, `exec`, shell metacharacters in unexpected fields).
  - Single exact match per edit; size and count caps enforced.
- A fully compromised model emitting every forbidden edit must change nothing on disk.

## SCM / GitHub adapter

- Tokens are write-only: never returned, logged, or included in job payloads.
- The `ConnectionGuard` / `GitHubGuard` enforces: repo allowlist, endpoint allowlist, `remediation/<8hex>-<case>` branch format only, never `main`, no `.github/` writes, ≤20 writes per run, ≤10 open PRs.
- SSRF prevention: HTTPS only, port 443, no IP literals, no localhost/metadata hostnames, host allowlist per provider, DNS resolution must be globally routable.
- Dry-run is the default; `--live` is required for any real writes.

## Credential handling

- Secrets come only from AWS Secrets Manager (prod) or file-mounted Docker secrets (local). No env-var secret backend.
- Never log, echo, or include tokens in error messages or advisory text.
- Per-tenant KMS keys; Postgres RLS (FORCE) on all tenant tables.

## Audit

- All mutations go through `audit_append`. The audit table has triggers that block `UPDATE`/`DELETE`/`TRUNCATE`.
- Hash chain is verified by `audit_verify()`.
- Do not add any code path that modifies audit rows.

## Advisory / external data handling

- All external data (OSV, GHSA, KEV, EPSS, NVD) is treated as untrusted. License-filter on ingest (default deny).
- Sync failures keep last-good data; they never clear the store.
- GHSA GraphQL token is read-only, stored in the secret store, never logged.
