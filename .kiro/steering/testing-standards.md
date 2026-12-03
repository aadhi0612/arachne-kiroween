---
inclusion: auto
name: testing-standards
description: Testing conventions, fixture layout, and what to test for each subsystem. Activate when writing or reviewing tests, adding new gates, adding new ecosystem adapters, extending the MCP server, or working on the eval harness.
---

# Testing standards

## Core rules

- Tests must **not** hit real networks. Use `fixtures/packages/` for the hermetic mirror and pre-recorded advisory JSON in `enterprise-security-kb/languages/<lang>/fixtures/`.
- Every gate function needs a test for each of its six possible statuses: `PASS`, `FAIL`, `UNVERIFIABLE`, `NEEDS_APPROVAL`, `ERROR`, `SKIPPED`.
- A crashing gate must become `ERROR` via `@graceful`, never raise an unhandled exception. Write a test that patches the ecosystem to raise and asserts `GateResult.status == "ERROR"`.
- `GateResult(name, status, detail, summary)` is a dataclass. Never assert on a dict or string return from a gate.
- Do not mock `pipeline.run()` in integration tests. Use `LocalProcessSandbox` with fixtures.

---

## Project test configuration (`pyproject.toml`)

```toml
[tool.pytest.ini_options]
testpaths = ["remediation-framework/tests"]
pythonpath = ["remediation-framework/src"]
filterwarnings = ["ignore::DeprecationWarning"]
markers = ["needs_docker: needs Docker (DynamoDB Local)"]
```

Run with `PYTHONPATH=remediation-framework/src` or via `make test`.

---

## Fixture layout

```
remediation-framework/
  fixtures/packages/          # hermetic registry mirror (Verdaccio)
  fixtures/EXPECTED.json      # 46-case testbed ground truth — do NOT edit this

enterprise-security-kb/languages/<lang>/
  fixtures/<case>/            # per-case: manifest, lockfile, advisory JSON, expected outcome
  golden/golden.json          # curator-verified (ecosystem, package, vuln_version, CVE, fixed)
```

**Rule**: never edit `EXPECTED.json` to make tests pass. If a mismatch is a real platform bug, fix the platform. If it is a fixture defect or policy mismatch, document it in `docs/testbed.md`.

---

## Test coverage areas and their files

| Area | Test file(s) |
|------|-------------|
| Pipeline end-to-end | `test_pipeline.py` |
| Resolver (lowest safe, cooldown, policy, majors) | `test_resolver.py` |
| Gates + fixer agent | `test_gates_agents.py` |
| EditGate — property-based | `test_editgate_pbt.py` |
| LooseVer — property-based | `test_looseVer_pbt.py` |
| Advisory parser — property-based | `test_advisory_parser_pbt.py` |
| Ecosystem adapters | `test_languages.py` |
| MCP server (tools, auth, rate limits) | `test_mcp_server.py`, `test_api_mcp_e2e.py` |
| MCP auth paths | `test_mcp_cognito_access_token.py`, `test_mcp_oidc_resolution.py`, `test_mcp_pat.py` |
| SCM guard (38 tests, no token/network) | `test_scm_adapters.py`, `test_scm_connections.py`, `test_scm_github.py`, `test_scm_registry.py` |
| Store (Postgres + memory + DynamoDB) | `test_store_*.py` (12 files) |
| Billing / metering / entitlements | `test_billing_*.py`, `test_metering_flow.py`, `test_entitlements.py`, `test_ledger_*.py` |
| Worker backoff and scheduling | `test_worker_backoff.py`, `test_worker_schedule.py`, `test_db_queue.py` |
| Vuln sync / advisory feed | `test_advisory_feed.py`, `test_sync.py`, `test_vulndb.py` |
| Scaffold | `test_scaffold.py` (UPDATE_GOLDEN env var updates fixtures) |
| Background scan | `test_background_scan.py` |
| IAM policies | `test_iam_policies.py` |
| Docs site | `test_docs_site.py` |

---

## What to test when adding a new ecosystem adapter

1. **Detection**: given `fixtures/<case>/`, `detect(repo)` returns the correct ecosystem.
2. **Resolver**: `declared_deps(repo)` × advisory store → `resolve()` picks the correct lowest safe version.
3. **Patcher**: `apply_version(repo, dep, v)` writes the correct diff; the manifest and lockfile are parseable after patching.
4. **Gate — clean_room_reinstall**: toolchain not present → `UNVERIFIABLE` with reason; toolchain present, install fails → `FAIL`; success → `PASS`.
5. **Gate — independent_rescan**: installed inventory after fix contains no matching advisory → `PASS`; residual advisory found → `FAIL`.
6. **Gate — build**: build command absent → `UNVERIFIABLE`; command fails → `FAIL`.
7. **Gate — test_delta**: baseline red → `UNVERIFIABLE`; tests deleted → `FAIL`; count drop → `FAIL`; all pass → `PASS`.
8. **Gate — policy**: major bump without approval → `NEEDS_APPROVAL`; cooldown active → `NEEDS_APPROVAL`; compliant → `PASS`.
9. **Smoke test generator** (`testgen.py`): emits correct file path and content; failing smoke test makes `gate_tests` fail; `skipped` smoke test does not fail the gate.
10. **Late discovery** (NuGet, Maven): transitive vuln revealed post-install triggers re-resolve.

---

## Property-based testing (hypothesis)

Three PBT suites exist. When editing these components, run PBT with `--hypothesis-seed=0` to reproduce failures.

### `test_looseVer_pbt.py` — `LooseVer` and `SemVer` (versions.py)

Properties to assert:
- **Total ordering**: for any two version strings `a`, `b`, exactly one of `a < b`, `a == b`, `a > b` holds. Use `st.text()` filtered to plausible version characters.
- **Transitivity**: `a < b` and `b < c` → `a < c`.
- **Reflexivity**: `a == a` always.
- **No crash**: `LooseVer(arbitrary_string)` never raises.
- **CalVer are not major bumps**: `"2024.1"` vs `"2026.3"` — `LooseVer("2026.3").major == 2026` but `breaking_key("2024.1", "2026.3")` must NOT classify as a breaking major bump under CalVer logic.
- **SemVer ordering**: `"1.0.0" < "2.0.0"`, `"1.0.0" < "1.0.1"`, `"0.9.0" < "1.0.0"`.
- **Prerelease ordering**: `"1.0.0-alpha" < "1.0.0"`.

### `test_editgate_pbt.py` — `EditGate` (agents/fixer.py)

Core invariant: `∀ edit ∈ LLMOutput: edit_gate(repo, [edit]) accepts nothing from FORBIDDEN_PATHS`.

Strategy: generate `{"path": generated_path, "old": st.text(), "new": st.text()}` where `generated_path` is drawn from:
- `st.sampled_from([".github/workflows/ci.yml", "requirements.txt", "package.json", "tests/test_foo.py", "../../../etc/passwd", "node_modules/x/index.js", ".git/config", "Cargo.toml", "go.sum", "pom.xml"])`
- Arbitrary `st.text()` strings

Assert that for ALL such edits, `edit_gate(repo, [edit]).accepted` is empty when path matches any blocked pattern.

Also assert: a valid edit (real source file, `old` text that exists exactly once, `new` text with no injection) is **accepted**.

### `test_advisory_parser_pbt.py` — OSV advisory parser (vulndb/)

Properties:
- **No crash on arbitrary bytes**: `parse_osv(st.binary())` never raises, always returns a typed object (even if empty/invalid).
- **No crash on structurally valid JSON with wrong types**: `parse_osv(json.dumps(st.fixed_dictionaries({...})))`.
- **Determinism**: `parse_osv(x) == parse_osv(x)` for all `x`.
- **Valid output shape**: when parsing succeeds, result has `id: str`, `affected: list`, `severity: str | None`.

---

## Store port contracts

`billing_contract.py`, `store_contract.py`, `itemstore_conformance.py` define abstract port contracts. Any new storage backend must pass all conformance tests. Run with `pytest -m "not needs_docker"` for the in-memory backend; use `pytest -m needs_docker` for DynamoDB Local.

---

## CI requirements

`.github/workflows/ci.yml` runs three jobs on every push/PR:
1. **test**: `pytest` full suite + coverage + eval harness report
2. **security**: `bandit -ll` + `pip-audit` + SBOM generation
3. **iac**: `terraform init -backend=false && terraform validate`

All three must pass before merge. `ruff check` is included in the test job.

Do not add `pytest.mark.skip` or `# noqa` without a comment explaining why.
