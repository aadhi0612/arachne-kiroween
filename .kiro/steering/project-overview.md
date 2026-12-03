---
inclusion: always
---

# Arachne — Autonomous Vulnerability Remediation Platform

## What this project is

Arachne finds vulnerable open-source dependencies, writes a deterministically verified fix, and opens a pull request carrying the evidence (gate results, diff, generated smoke tests, confidence label). It is not an alert tool — it closes the loop from "advisory detected" to "PR ready to merge", with one human approval gate.

The key distinction: the resolver, patcher, and all five validation gates are fully deterministic. The LLM fixer agent is used only for residual first-party code breakage, has no tools, and every output passes through a hard deterministic `EditGate` before touching disk.

---

## Repository layout

```
arachne-build/
├── remediation-framework/
│   ├── src/remediation/          ← all Python source code
│   ├── tests/                    ← 81 test files
│   ├── evals/                    ← evaluation harness + reports
│   ├── migrations/               ← Alembic DB migrations
│   └── fixtures/packages/        ← hermetic registry mirror packages
├── enterprise-security-kb/
│   ├── languages/<lang>/         ← per-language: packs/, golden/, fixtures/, STATUS.md
│   ├── vulndb/                   ← KEV/EPSS joins, osv_swagger.snapshot.json
│   └── policy/                   ← approved versions, policy config
├── docs/                         ← documentation (architecture, security, testbed, ...)
├── infra/terraform/              ← AWS IaC (validated, not applied)
├── docker/                       ← Dockerfile, docker-compose.yml, toolchain images
├── scripts/                      ← build_golden.py, check_osv_swagger.py, web_build.py, docs_site/
├── .github/workflows/            ← ci.yml, osv-api-drift.yml, sync.yml
└── .kiro/                        ← specs, hooks, steering
```

---

## Key source modules

| Module | Purpose |
|--------|---------|
| `pipeline.py` | Orchestration: planner → resolver → patcher → fixer → validator → PR-writer |
| `resolver.py` | Deterministic lowest-safe-version resolution; `Policy` dataclass |
| `gates.py` | Five validation gates returning `GateResult` |
| `agents/fixer.py` | LLM fixer agent + `EditGate` (all safety filtering) |
| `agents/llm.py` | MockLLM / AnthropicLLM / BedrockLLM adapters |
| `versions.py` | `SemVer`, `LooseVer`, `cmp`, `parse`, `breaking_key` |
| `testgen.py` | Deterministic per-package smoke test generation |
| `packs.py` | Load context packs (SKILL.md + data.yaml) for the agent |
| `worker.py` | Worker loop: lease/heartbeat/complete/fail-with-retry |
| `queue.py` | Postgres job queue; SKIP LOCKED; exponential backoff; dead-letter |
| `bootstrap.py` | Composition root: reads all env vars, wires Service/auth/worker |
| `api/app.py` | FastAPI app: all Workbench API routes + static serving |
| `mcp/server.py` | MCP server (9 tools, 4 auth paths, rate limiting) |
| `service.py` | Service facade wrapping store, vulndb, registry, LLM, SCM |
| `connections.py` | SCM connection management (SSRF guards, DNS validation) |
| `sandbox.py` | `LocalProcessSandbox` / `DockerSandbox` abstractions |
| `sync/` | Upstream data sync: OSV bulk, GHSA GraphQL, CISA KEV, EPSS |
| `vulndb/` | Vulnerability store, advisory models, OSV/GHSA parsers |
| `store/` | Storage port: Postgres, DynamoDB, in-memory backends |
| `scm/` | SCM adapters: GitHub, GitLab, Bitbucket, local |

---

## Pipeline flow (complete)

```
API POST /api/jobs  →  queue.enqueue()  →  worker.claim()  →  pipeline.run()
  1. PLANNER        — detect ecosystem, declared_deps × vuln store → findings
  2. RESOLVER       — resolve() → lowest safe version per advisory (cooldown, policy)
  3. BASELINE       — gate_clean_room + run_tests + installed_deps (before)
  4. LATE DISCOVERY — (Maven/NuGet) installed deps reveal transitive vulns → re-resolve
  5. PATCHER        — apply_version + testgen.refresh
  6. VALIDATE loop  — gate_clean_room + gate_build + run_tests (up to 3×; pip retries on install fail)
  7. FIXER          — (resolver_agent strategy, on fail) propose → edit_gate → apply → re-validate
  8. GATES          — gate_rescan + gate_tests + gate_policy (all results collected)
  9. OUTCOME        — verified / failed / unverifiable / needs_approval / no_fix_available / nothing_to_fix
 10. EVIDENCE       — diff + gate results + smoke tests + confidence label
 11. PR             — svc.open_pr() on request (POST /api/jobs/{jid}/open-pr); review and merge on the git platform
```

---

## Ecosystem support

| Ecosystem | Adapter file | OSV name | Tier | Detection file(s) |
|-----------|-------------|---------|------|-------------------|
| pip | `pip.py` | PyPI | 1 | `requirements.txt` |
| Poetry | `poetry.py` | PyPI | 2 | `pyproject.toml` (poetry section) |
| npm | `npm.py` | npm | 1 | `package.json` + `package-lock.json` |
| yarn | `yarn.py` | npm | 1 | `yarn.lock` |
| Meteor | `meteor.py` | npm | 2 | `.meteor/` |
| Maven | `others.py:MavenEcosystem` | Maven | 1 | `pom.xml` |
| Go | `others.py:GoEcosystem` | Go | 1 | `go.mod` |
| Cargo | `others.py:CargoEcosystem` | crates.io | 1 | `Cargo.toml` |
| Composer | `others.py:ComposerEcosystem` | Packagist | 2 | `composer.json` |
| Bundler | `others.py:BundlerEcosystem` | RubyGems | 1 | `Gemfile` |
| NuGet | `others.py:NuGetEcosystem` | NuGet | 1 | `*.csproj` |
| Pub, SwiftURL, Hex, Actions | — | — | 3 | detect only |

**REGISTRY order** (first match wins): Poetry → Pip → Meteor → Yarn → npm → Maven → Go → Cargo → Composer → Bundler → NuGet → Tier 3

---

## Development commands

```bash
make setup    # python3 -m venv .venv && pip install -r requirements.lock
make demo     # python -m remediation.demo  (full pipeline on a fixture repo)
make test     # pytest remediation-framework/tests -q  (81 test files)
make eval     # python -m remediation.evalharness  (mock LLM eval harness)
make lint     # ruff check remediation-framework/src
make sast     # bandit -q -r remediation-framework/src -ll
make audit    # pip-audit -r requirements.lock
make sbom     # cyclonedx-py → sbom.cdx.json
make golden   # scripts/build_golden.py (requires network, queries OSV)
make up       # docker-compose -f docker/docker-compose.yml up --build
make sync     # python -m remediation sync --source all
make drift    # scripts/check_osv_swagger.py
```

**Local web server:**
```bash
cd remediation-framework/src/remediation/api/web
python3 -m http.server 8099
# Landing: http://localhost:8099/public/index.html
# App:     http://localhost:8099/app/index.html
# Docs:    http://localhost:8099/docs/
```

---

## Code conventions

- Python 3.12+. All public functions and classes are typed.
- Gate functions return `GateResult`, never raise. A crashing gate returns `GateResult(name, ERROR, ...)` via `@graceful`.
- Job outcomes are exactly one of: `verified`, `failed`, `unverifiable`, `needs_approval`, `no_fix_available`, `nothing_to_fix`.
- Confidence labels: `high` (deterministic, no major bump), `medium` (approved major), `low` (LLM touched first-party code or unverifiable baseline).
- Never pass credentials into the sandbox. Orchestrator holds all SCM and LLM credentials.
- Advisory text, build logs, and repo source are always wrapped as `<untrusted>` data before entering any LLM context.
- Tests must not hit real networks. Use `fixtures/` and the hermetic mirror at `http://mirror:4873` or `http://localhost:4873`.
- New ecosystems: add `STATUS.md` under `enterprise-security-kb/languages/<lang>/` before writing any pipeline code.
- API routes use FastAPI dependency injection for auth (`Principal` from `auth.py`).
- All Postgres mutations are RLS-scoped to the current tenant. Never set `BYPASSRLS`.
- `ruff` is configured for `line-length = 200`, `select = ["E9", "F"]` (syntax errors + pyflakes only).
