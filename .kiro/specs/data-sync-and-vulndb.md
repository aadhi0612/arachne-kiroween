# Spec: Vulnerability Data Sync and VulnDB

## Overview

Arachne maintains a local vulnerability database (`enterprise-security-kb/`) that is synced from upstream sources every 6 hours by the CI `sync.yml` workflow and optionally by the worker. The store powers the resolver (advisory lookup), the threats API, the scan step, and the golden set verification.

---

## Requirements

### R1 — Data sources
- **OSV bulk** (`sync.osv`): Downloads per-ecosystem advisory bundles from `osv.dev`. Licence-filtered (default deny). Records `fetched_at` per source.
- **GHSA GraphQL** (`sync.ghsa`): Queries GitHub Advisory Database via GraphQL. Token: read-only scope, stored in Secrets Manager.
- **CISA KEV** (`sync.kev`): Downloads from `cisa.gov/known-exploited-vulnerabilities-catalog` (public domain). Joins KEV IDs to OSV advisories.
- **EPSS** (`sync.epss`): Downloads from `first.org`. Joins EPSS scores to OSV IDs.

### R2 — Advisory model
Each advisory has: `id`, `aliases`, `severity`, `affected` (list of `{package, ecosystem, ranges}`), `fixed_versions`, `epss_score`, `kev_flag`, `source`, `fetched_at`.

### R3 — OSV API drift detection
- `enterprise-security-kb/vulndb/osv_swagger.snapshot.json` is the committed API shape.
- `scripts/check_osv_swagger.py` downloads live Swagger, compares with `remediation.sync.drift.compare`.
- Runs weekly in `osv-api-drift.yml` and on any PR touching `sync/osv_client.py`.
- On drift: opens a GitHub issue. `--update` flag accepts the new shape.

### R4 — Golden set
- Curator-verified rows in `enterprise-security-kb/languages/<lang>/golden/golden.json`.
- Each row: `{ecosystem, package, vulnerable_version, cve, expected_fixed_version}`.
- `scripts/build_golden.py` queries `api.osv.dev` for each row, runs the internal `affected_ranges` matcher, writes passing rows and rejects separately.
- Used by `make golden` and by `sync.yml` (creates a PR if golden data changed).

### R5 — Sync scheduling
- Worker (`worker.py`): `maybe_sync(interval_hours)` called at top of each `run_once()`. Uses a Postgres advisory lock to prevent duplicate runs across multiple workers.
- CI: `sync.yml` runs every 6 hours. If data changed: creates branch `data/sync-<timestamp>`, commits, opens PR.
- `/readyz`: checks `SYNC_STALE_HOURS` (default 48). Returns 503 if data is too stale.

### R6 — Per-language knowledge base packs
Each pack in `enterprise-security-kb/languages/<lang>/packs/<ecosystem>/` contains:
- `SKILL.md`: YAML frontmatter + plain-text facts for the fixer agent (lockfile conventions, override mechanics, test command, what NOT to do).
- `data.yaml`: machine-readable facts (`test_command`, `override_mechanics`, `breaking_changes`, `approved_versions`).
- Loaded by `packs.load_pack(kb_root, ecosystem)` and passed as context to the fixer agent.

---

## Completed tasks

- [x] OSV bulk sync (`sync/osv_bulk.py` or similar)
- [x] GHSA GraphQL sync with token from Secrets Manager
- [x] CISA KEV sync and join to OSV IDs
- [x] EPSS sync and join to OSV IDs
- [x] Advisory store: `store.lookup(ecosystem, name, version)` → list of advisories
- [x] `vulndb/` advisory models and OSV/GHSA parsers
- [x] `osv_swagger.snapshot.json` committed and drift-checked weekly
- [x] `scripts/check_osv_swagger.py`: drift detection, `--update` flag
- [x] `osv-api-drift.yml` CI workflow: weekly + on PR, opens GitHub issue on drift
- [x] `sync.yml` CI workflow: every 6 hours, `build_golden.py`, PR on change
- [x] Golden set for Python, JavaScript, Go, Java, Rust, Ruby, .NET
- [x] Per-language packs: pip, npm, go, maven, cargo, bundler, nuget, composer
- [x] `packs.load_pack()`: SKILL.md + data.yaml loading, `breaking_changes` rewrites
- [x] Worker `maybe_sync()` with advisory lock
- [x] `/readyz` staleness check against `SYNC_STALE_HOURS`
- [x] `test_sync.py`, `test_vulndb.py`, `test_advisory_feed.py`
- [x] SOURCES.md in `vulndb/` with licence attribution for all sources

## Roadmap (not in this submission)

- [ ] Database-backed advisory store (query by package) instead of loading full shards into memory
- [ ] Extend golden set to Go/Rust/PHP/Ruby/NuGet with human-reviewed rows
- [ ] NVD CVSS integration (currently EPSS-only for severity scoring)
- [ ] Licence filter UI (currently hardcoded default-deny in code)
- [ ] Advisory deduplication across OSV + GHSA (some advisories appear in both with different IDs)
