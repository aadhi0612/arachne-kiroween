---
inclusion: always
---

# Arachne — Autonomous Vulnerability Remediation Platform

## What this project is

Arachne is an agentic platform that finds vulnerable open-source dependencies, writes a verified fix, and opens a pull request carrying the evidence. It is not an alert tool — it closes the loop from "advisory detected" to "PR ready to merge", with every gate result attached.

## Architecture summary

- **Pipeline stages**: planner → resolver → patcher → 5 gates → PR-writer
- **Five gates**: `clean_room_reinstall`, `independent_rescan`, `build`, `test_delta`, `policy`
- **Outcomes**: `verified`, `failed`, `unverifiable`, `needs_approval`, `no_fix_available`, `nothing_to_fix`
- **LLM usage**: only the `fixer` agent (residual breakage); the resolver, patcher and all gates are deterministic. The LLM gets NO tools; output is filtered by a deterministic `EditGate`.
- **Sandbox**: `LocalProcessSandbox` for dev/tests; `DockerSandbox` with egress-limited allowlisting proxy for production runs.

## Key directories

| Path | Purpose |
|---|---|
| `remediation-framework/src/remediation/` | All pipeline, API, MCP, and UI code |
| `enterprise-security-kb/` | Vuln DB, per-language packs, policy |
| `remediation-framework/tests/` | Test suite (run with `make test`) |
| `remediation-framework/evals/` | Eval harness and reports |
| `docs/` | Full documentation |

## Language support (Tier 1 = end-to-end verified)

Python (pip), JavaScript (npm/yarn), Go, Java (Maven), Rust (Cargo), Ruby (Bundler), .NET (NuGet). Poetry and Meteor are Tier 2 (experimental).

## Development commands

```bash
make setup    # create venv, install deps
make demo     # run the demo pipeline
make test     # pytest suite
make eval     # evaluation harness
make lint     # ruff
make sast     # bandit
make audit    # pip-audit
```

## Code conventions

- Python 3.11+, typed throughout. Prefer explicit types over `Any`.
- All gate functions return a `GateResult` dataclass, never raise. `error` is a valid gate outcome.
- Never pass credentials into the sandbox. The orchestrator holds all SCM and LLM credentials.
- Advisory text, build logs, and repo source are always wrapped as untrusted data before entering the LLM context.
- Tests must not hit real networks. Use `fixtures/` and the hermetic mirror.
- New ecosystems: add a `STATUS.md` under `enterprise-security-kb/languages/<lang>/` before writing any pipeline code.
