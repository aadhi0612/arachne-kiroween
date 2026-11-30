---
inclusion: auto
name: testing-standards
description: Testing conventions and standards for the Arachne pipeline. Activate when writing or reviewing tests, adding new gates, adding new ecosystem adapters, or working on the eval harness.
---

# Testing standards

## Core rules

- Tests must NOT hit real networks. Use `fixtures/packages/` for the hermetic mirror and pre-recorded advisory fixtures.
- Every new gate function needs a test for each possible outcome: `pass`, `fail`, `unverifiable`, `error`, `skipped`.
- A crashing gate must become `error`, never raise an unhandled exception.
- `GateResult` is a dataclass; never return a plain dict or string from a gate.

## Fixture layout

```
remediation-framework/fixtures/
  packages/          # hermetic mirror: fake package tarballs
  EXPECTED.json      # ground-truth outcomes for the 46-case testbed
enterprise-security-kb/languages/<lang>/fixtures/
  <case>/            # per-case: manifest, lockfile, advisory, expected outcome
```

## What to test when adding an ecosystem

1. **Resolver**: given a known advisory + manifest, picks the correct lowest safe version.
2. **Patcher**: writes correct manifest and lockfile diff.
3. **Gate — clean_room_reinstall**: toolchain not present → `unverifiable` with reason; toolchain present, install fails → `fail`.
4. **Gate — test_delta**: baseline red → `unverifiable`; tests deleted → `fail`; count drop → `fail`.
5. **Gate — policy**: major bump without approval → `needs_approval`; cooldown period active → `needs_approval`.
6. **Smoke test generator**: emits correct file, proves version + importability.
7. **Guard / SCM adapter**: 38 unit tests exist for `scm/guard.py`; add one per new endpoint you allowlist.

## Eval harness

`make eval` runs `remediation-framework/evals/` using the **MockLLM** only (no real Anthropic/Bedrock). The harness compares resolver output, agent output, and gate results against golden fixtures. Add a golden row in `enterprise-security-kb/languages/<lang>/golden/` for every new advisory.

## Property-based testing

Use `hypothesis` for:
- Version comparison functions (`LooseVer`, PEP 440, semver) — fuzz with arbitrary version strings, assert total ordering and no crashes.
- `EditGate` — fuzz with arbitrary LLM-emitted JSON, assert no forbidden path is ever written.
- Advisory parsing — fuzz with malformed OSV JSON, assert the parser never crashes and always returns a typed result.

## CI

`.github/workflows/ci.yml` runs: `pytest`, `ruff`, `bandit`, `pip-audit`. All must pass on every PR.
