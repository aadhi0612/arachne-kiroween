# Kiroween 2026 Hackathon — Submission

**Project name:** Arachne — Autonomous Vulnerability Remediation Platform  
**Hashtag:** #KiroweenHackathon26  
**Category:** Costume Contest  
**GitHub repo:** https://github.com/aadhi0612/arachne-kiroween  
**Live URL:** https://kiroween.withaadhi.com (landing, `/simulator`, `/docs`, and the working app at `/app`)  
**Demo video:** [YouTube link — to be added before submission]

---

## Project description

Arachne is an autonomous dependency-vulnerability remediation agent. It connects to a repository, identifies vulnerable dependencies, picks a deterministically verified lowest-safe upgrade version, runs five validation gates (reinstall, rescan, build, test delta, policy), and opens a pull request carrying the full evidence bundle — the gate results, the diff, generated smoke tests, and a confidence label — when a person clicks Open PR. A major version jump also needs a person's approval.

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

## Vulnerability data, refreshed every six hours

Arachne keeps its own vulnerability database current. A scheduled job runs **every six hours (four times a day)**,
pulls the OSV bulk data, the CISA Known Exploited Vulnerabilities catalogue, EPSS exploit-likelihood scores and
CISA news, and publishes a new versioned snapshot. The manifest is written last, so readers never see a half-updated
set. Scans, the MCP advisory tools and the home page figures read this data.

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

**Fresh data:** a scheduled job refreshes Arachne's vulnerability database every six hours from OSV, CISA KEV, EPSS and CISA news.

**Supported languages (Tier 1 — end-to-end verified):** Python (pip), JavaScript (npm/yarn), Go, Java (Maven), Rust (Cargo), Ruby (Bundler), .NET (NuGet).

**MCP integration:** An MCP server exposes 9 tools so AI coding assistants can query the vulnerability database, propose safe versions, and trigger remediation jobs directly from the chat context.

**Halloween theme:** The landing page is "Hollowmere: A Night of Lanterns" — a single-file HTML/CSS/JS illustrated descent with five Halloween scenes, animated ghost-light waterfalls, ghost sprites that flee the cursor, bat flapping, lava streams, and particle systems — specified in a Kiro spec.

---

## How Kiro was used

Arachne is built with Kiro.

**Arachne inside Kiro:** a Power, a custom agent, a dependency-guard hook and a 9-tool MCP server, so a developer can go from "am I exposed?" to a verified pull request in the IDE.

### Specs (`.kiro/specs/`)
| Spec | Covers |
|---|---|
| `vulnerability-remediation-pipeline.md` | Resolver, patcher, five gates, evidence bundle |
| `mcp-server.md` | Authentication, rate limits and the tool contracts |
| `api-and-workbench.md` | Web API and app |
| `data-sync-and-vulndb.md` | Advisory data sync |
| `halloween-landing.md` | The landing page, scene by scene |
| `landing-and-docs-ux.md` | Landing flow showcase and docs diagrams. Written after the feature was built |
| `scm-oauth-integrations.md` | GitLab, Bitbucket and private repository cloning. Written after the feature was built |
| `threat-news-and-advisory-feed.md` | Public threat news and the advisory feed. Written after the feature was built |

### Steering (`.kiro/steering/`)
`project-overview` is always included. `security-constraints`, `testing-standards`, `api-and-data-model` and
`infra-and-deployment` load when relevant; `landing-page` loads by file match.

### Hooks (`.kiro/hooks/`)
| Hook | Fires on | Does |
|---|---|---|
| `security-review` | before a file write | Checks the edit against the security constraints |
| `migration-safety-check` | before a file write | Checks database migrations |
| `lint-on-save` | Python save | Runs ruff |
| `docs-check-on-save` | docs page save | Rebuilds the docs |
| `test-after-task` | spec task finished | Runs the tests |
| `sast-on-session-start` | session start | Runs bandit |
| `arachne-dependency-guard` | manifest save | Asks Arachne about the changed versions |

### Custom agent (`.kiro/agents/arachne-remediator.json`)
Triage, then fix only on request. Read tools are pre-approved; `fix_submit` and `pr_open` always ask.

### Power (`powers/arachne/`)
An Agent Plugins package: `plugin.json`, `mcp.json`, two skills (`triage-vulnerabilities`,
`fix-and-open-pr`) and `dev.kiro/` instructions and steering. Import it from the Powers panel.

### MCP
Arachne is itself an MCP server with 9 tools. `.kiro/settings/mcp.json` connects this workspace to it.

### Property-based testing
Hypothesis tests cover the version comparator, the edit guard and the advisory parser
(`remediation-framework/tests/test_*_pbt.py`).

### Checks on these files
`remediation-framework/tests/test_kiro_assets.py` fails if the agent or skills name a tool the server does
not have, if a write tool is pre-approved, or if a Kiro file contains a token or a machine-specific path.

---

## Demo instructions

```bash
git clone https://github.com/aadhi0612/arachne-kiroween
cd arachne-kiroween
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
