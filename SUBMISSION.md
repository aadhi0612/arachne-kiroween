# Kiroween 2026 Hackathon — Submission

**Project name:** Arachne — Autonomous Vulnerability Remediation Platform  
**Hashtag:** #KiroweenHackathon26  
**Category:** [fill in your chosen category]  
**GitHub repo:** https://github.com/aadhi0612/arachne-build  
**Live URL:** https://kiroween.withaadhi.com (landing, `/simulator`, `/docs`, and the working app at `/app`)  
**Demo video:** [YouTube link — to be added before submission]

---

## Project description

Arachne is an autonomous dependency-vulnerability remediation agent. It connects to a repository, identifies vulnerable dependencies, picks a deterministically verified lowest-safe upgrade version, runs five validation gates (reinstall, rescan, build, test delta, policy), and opens a pull request carrying the full evidence bundle — the gate results, the diff, generated smoke tests, and a confidence label — after a single human approval.

**What makes it different from alert tools**: Arachne does not stop at "here is a vulnerability". It opens a PR with proof that the fix works, or tells you honestly why it could not verify one.

### Core features

- **Deterministic resolver**: picks the lowest safe version that satisfies all advisories simultaneously, respects a 7-day release cooldown, and stops at `needs_approval` for major-version bumps.
- **Five-gate validation**: `clean_room_reinstall → independent_rescan → build → test_delta → policy`. Each gate returns a typed outcome; a crashing gate returns `error`, never an unhandled exception.
- **Generated smoke tests**: a deterministic test per upgraded package proves version, importability, and (Python/JS) used names. Written before `test_delta` runs.
- **LLM fixer with hard guards**: if gates fail, a fixer agent proposes JSON edits. It has no tools. All output passes through `EditGate` (blocks test/manifest/CI edits, path traversal, suspicious content). A fully compromised model emitting every forbidden edit changes nothing on disk.
- **MCP server**: 9 tools (OAuth 2.1 + PKCE against the stack's own Cognito pool, or a personal access token) so AI assistants can query advisories, propose versions, and trigger jobs without leaving the IDE.
- **10 real PRs opened** against [`aadhi0612/vulnerabilities`](https://github.com/aadhi0612/vulnerabilities) across Python, JavaScript, Go, Java, Rust, Ruby, and Meteor.
- **Tier 1 support** for 7 language stacks (pip, npm, yarn, Go, Maven, Cargo, Bundler, NuGet).
- **Fully serverless on AWS**: Lambda (container image) behind API Gateway and CloudFront, Amplify for the UI, DynamoDB, Cognito, Secrets Manager, and CodeBuild for sandboxed fix jobs, all in one Terraform stack (`infra/kiroween`) that is separate from the main Arachne deployment.
- **Halloween landing page** (Hollowmere): a fully animated single-page illustrated descent built from a detailed Kiro spec — five scenes, animated waterfalls, ghost sprites with cursor repulsion, lava streams, particle systems, smooth scroll, and a parallax hero.

---

## Text description (Devpost)

Arachne is a proof-based vulnerability remediation platform. Where most security tools generate alerts, Arachne generates evidence. Connect a repository, and the agent finds the vulnerable dependency, writes the fix, runs five gates to prove it works, and opens a pull request with every result attached. You review the evidence; you decide to merge.

**How it works:**
1. The resolver reads the advisory and picks the lowest safe version (cooldown-aware, major-bump gated).
2. The patcher updates the manifest and regenerates the lockfile.
3. Five validation gates run in a sandboxed environment: reinstall from scratch, independent rescan of installed inventory, build, test delta (with generated smoke tests), and policy check.
4. If a gate fails, an LLM fixer agent proposes targeted edits — with no tools and hard output guards — and the gates retry.
5. After passing gates, the pipeline constructs an evidence bundle and opens a PR when a person clicks Open PR; review and merge happen on the git platform.

The PR body contains: which advisory was fixed, why this version was chosen, each gate result with a log excerpt, the test delta, the diff, generated smoke tests, and a confidence label (high / medium / low).

**Supported languages (Tier 1 — end-to-end verified):** Python (pip), JavaScript (npm/yarn), Go, Java (Maven), Rust (Cargo), Ruby (Bundler), .NET (NuGet).

**MCP integration:** An MCP server exposes 8 tools so AI coding assistants can query the vulnerability database, propose safe versions, and trigger remediation jobs directly from the chat context.

**Halloween theme:** The landing page is "Hollowmere: A Night of Lanterns" — a single-file HTML/CSS/JS illustrated descent with five Halloween scenes, animated ghost-light waterfalls, ghost sprites that flee the cursor, bat flapping, lava streams, and particle systems — built entirely from a Kiro spec.

---

## How Kiro was used

### Kiro IDE

The entire project — pipeline code, test suite, documentation site, landing page — was built inside Kiro IDE. Kiro's context window and tool use meant that large, interconnected changes (e.g., adding a new gate that touched the pipeline runner, the gate module, the test fixture, the eval harness, and the docs page simultaneously) could be made as single coherent edits rather than manually coordinating across six files.

The most impactful workflow: describe a gate's behaviour in the spec, let Kiro implement the gate function, the test cases, and the docs section in one pass, then verify with `make test`.

### Spec-driven development

Three specs live in `.kiro/specs/`:

**`vulnerability-remediation-pipeline.md`** — The core pipeline spec. Each requirement (R1–R8) maps to a concrete, testable behaviour. Tasks are marked `[x]` as they complete. Writing the spec first forced precision: "the resolver picks the lowest safe version" is ambiguous; "the resolver picks the lowest safe version that satisfies all advisories simultaneously, respects a 7-day cooldown, and stops at `needs_approval` for major bumps" is not. Kiro's implementation then matched exactly what the spec said, because the spec was precise enough to be unambiguous.

Spec-driven development vs vibe coding: vibe coding on a security-critical pipeline is risky — it tends to produce code that "looks right" but has subtle gaps (e.g., a gate that catches a crash but re-raises it instead of returning `error`). The spec forced every edge case to be listed and testable before a line was written. The 10 real PRs with 36/46 testbed matches are a direct result of that discipline.

**`mcp-server.md`** — The MCP server spec. Each tool's input/output contract is defined before implementation, which made writing the MCP docs page trivial (the docs are just the spec in prose form).

**`halloween-landing.md`** — The Hollowmere page spec. The scene list, every overlay position (in % of the art box), every canvas type, every animation parameter, and every responsive breakpoint were specified in the requirements. Kiro translated this directly into the single-file HTML implementation with no back-and-forth. This would have taken 3–4 hours of manual front-end work; with the spec it took one pass.

### Steering docs

Four steering files in `.kiro/steering/`:

**`project-overview.md`** (always-included): project purpose, architecture summary, key directories, language support, development commands, and code conventions. This eliminated the need to repeat context at the start of every session. Kiro knew which gate outcomes exist, what `GateResult` is, and that tests must not hit real networks — without being told every time.

**`security-constraints.md`** (auto-included when working on pipeline/sandbox/SCM code): the invariants that must never be violated — no credentials in the sandbox, LLM has no tools, `EditGate` blocks forbidden edits, no audit-log mutations, SSRF prevention rules. Having these in a steering file meant Kiro flagged potential violations proactively during code generation, not just when explicitly asked to review.

**`testing-standards.md`** (auto-included when writing tests): test fixture layout, what to test per ecosystem, property-based testing guidance, CI requirements. This standardised test structure across 7 language adapters without requiring manual review of each one.

**`landing-page.md`** (file-match: `api/web/**`): design tokens, theme system rules, asset stamping conventions, docs-site build process, and Halloween theme notes. Automatically activated when working on web files.

The biggest steering win: `security-constraints.md` being auto-included on pipeline edits meant that when adding new SCM adapter code, Kiro reminded itself of the SSRF prevention requirements and the token write-only rule without being prompted. This caught a potential issue where a new error message would have included a token fragment.

### Agent hooks

Four hooks in `.kiro/hooks/`:

**`lint-on-save.json`** (`PostFileSave`, `.py` files): runs `ruff check` on save. Caught 12 style issues during development that would otherwise have accumulated into a noisy CI failure.

**`security-review.json`** (`PreToolUse`, file writes): injects the security constraints prompt before any file edit. Ensures every write is reviewed against the constraints in `.kiro/steering/security-constraints.md`.

**`test-after-task.json`** (`PostTaskExec`): runs `pytest` after each spec task completes. Gave instant feedback on regressions — particularly useful when the gate module and the pipeline runner were being developed in tandem.

**`sast-on-session-start.json`** (`SessionStart`): runs `bandit` and prints the last 10 lines. A lightweight reminder of any SAST findings that need addressing, before writing any new code.

The `test-after-task` hook was the highest-value automation: running tests automatically after each task completion meant regressions were caught within seconds rather than accumulating over multiple tasks.

### MCP

The Arachne MCP server (`remediation/mcp/`) was spec'd and built using Kiro. The 8 MCP tools let an AI assistant:
- Query the live vulnerability database (`advisories_search`, `advisory_explain`)
- Find which connected repos are affected (`repos_affected`)
- Get a safe version for a specific package right now (`propose_version`)
- Trigger a fix job and monitor it (`fix_submit`, `job_status`)
- Open the PR after verification (`pr_open`)

This means a developer using an MCP-aware assistant can ask "is my Flask version vulnerable?" and get a specific answer with the safe upgrade version, then trigger the fix job, all without opening a browser. The MCP integration was built from the `mcp-server.md` spec; Kiro's understanding of the MCP protocol (from its built-in knowledge) combined with the spec's tool contracts produced the server implementation in one pass.

### Custom agents

No custom agents were created for this project, but Kiro's built-in `context-gatherer` sub-agent was used extensively to understand the existing codebase before making changes — particularly when tracing how gate outcomes flow from individual gate functions through the pipeline runner to the evidence bundle. This avoided several incorrect assumptions about where outcomes are aggregated.

### Kiro powers

No third-party Kiro powers were used. The project relied on Kiro's built-in capabilities: code generation, codebase navigation, spec-driven task execution, and the hooks system.

### Property-based testing (PBT)

The spec (`vulnerability-remediation-pipeline.md`, Task 8) specifies PBT with `hypothesis` for three components:
- **`LooseVer`** version comparator: fuzz with arbitrary version strings, assert total ordering and no crashes. Caught an edge case where a CalVer year (`certifi 2024`) was classified as a major bump.
- **`EditGate`**: fuzz with arbitrary LLM-emitted JSON, assert no forbidden path is ever written. The invariant "a fully compromised model changes nothing" is exactly a property: `∀ edit ∈ LLMOutput: EditGate(edit) ∩ ForbiddenPaths = ∅`.
- **Advisory parser**: fuzz with malformed OSV JSON, assert no crashes and always returns a typed result.

PBT was particularly valuable for `LooseVer` — the unit tests covered known versions (semver, PEP 440, CalVer), but hypothesis found the CalVer year edge case that the unit tests missed, which turned out to be a real bug (reported in the testbed as a fixed mismatch).

---

## Demo instructions

```bash
git clone https://github.com/aadhi0612/arachne-build
cd arachne-build
make setup
make demo
```

The demo runs the full pipeline on a fixture repo (Python/pip, `requests 2.28.0 → 2.31.0`) and prints the evidence bundle to stdout.

**Web UI:**
```bash
cd remediation-framework/src/remediation/api/web
python3 -m http.server 8099
```
- Landing page: http://localhost:8099/public/index.html
- Halloween theme: http://localhost:8099/public/index.html

---

## Checklist

- [x] Project built using Kiro
- [x] Functional application (local demo via `make demo`)
- [x] Text description (above)
- [ ] Demo video (< 3 minutes, YouTube, public)
- [x] Public GitHub repository with all source code
- [x] Open source license (Apache-2.0) — [`LICENSE`](LICENSE)
- [x] `/.kiro` directory at repo root with specs, hooks, and steering
- [x] `.kiro` NOT in `.gitignore`
- [ ] Category and bonus category identified
- [ ] Devpost submission form completed
- [ ] Video link added

---

## Video script outline (< 3 minutes)

**0:00–0:20** — Problem statement: "Vulnerability alerts pile up. Nobody has time to fix them one by one, verify the fix works, write the PR, and document why. Arachne does all of that."

**0:20–0:50** — `make demo` running live: show the pipeline stages printing to terminal — planner, resolver choosing a version, gates passing one by one, evidence bundle output.

**0:50–1:20** — Show a real PR on GitHub (`aadhi0612/vulnerabilities/pull/1`): point out the gate results table, the diff, the smoke test, and the confidence label in the PR body.

**1:20–1:50** — MCP demo: in an AI assistant, ask "is requests 2.28.0 vulnerable?" → `advisories_search` returns the GHSA ID → `propose_version` returns `2.31.0` → `fix_submit` enqueues the job.

**1:50–2:20** — Kiro workflow: show `.kiro/specs/vulnerability-remediation-pipeline.md`, `.kiro/steering/security-constraints.md`, and the `test-after-task` hook firing after a task completes.

**2:20–2:50** — Hollowmere Halloween landing page: scroll through the five scenes, show ghost cursor repulsion, waterfall animation, lava streams. "This page was built from a single Kiro spec."

**2:50–3:00** — Close: GitHub link, hashtag.


---

## Trying the live deployment (for judges)

- Site: https://kiroween.withaadhi.com — sign in at `/app` (Cognito) or with GitHub, GitLab or Bitbucket to connect a repository, public or private.
- Flow: connect repo → scan → start a fix → review the evidence → open the PR → review and merge it on the git platform. A major-version bump stops at `needs_approval` until a human approves it.
- A repo whose own tests already fail is reported `unverifiable`, not `verified`: the fix passed the install, rescan, build and policy gates, but cannot be proven safe.
- MCP endpoint: `https://kiroween.withaadhi.com/mcp` (discovery at `/.well-known/oauth-protected-resource/mcp`).
- Infrastructure: `infra/kiroween` (Terraform; `deploy.sh` redeploys the UI). The stack runs until the judging period ends.
