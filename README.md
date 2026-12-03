# Arachne — Autonomous Vulnerability Remediation Platform

> **Kiroween 2026 Hackathon submission.** Proof-gated dependency fixes, usable from inside [Kiro](https://kiro.dev).
> Live: https://kiroween.withaadhi.com

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Arachne finds vulnerable open-source dependencies, writes a verified fix, and opens a pull request carrying the evidence — the gates it passed, the diff, and why. It is not an alert tool. It closes the loop.

---

## Vulnerability data, refreshed every six hours

Arachne keeps its own vulnerability database current. A scheduled job runs **every six hours (four times a day)**,
pulls the OSV bulk data, the CISA Known Exploited Vulnerabilities catalogue, EPSS exploit-likelihood scores and
CISA news, and publishes a new versioned snapshot. The manifest is written last, so readers never see a half-updated
set. Scans, the MCP advisory tools and the home page figures read this data.

---

## Built with Kiro

### Arachne inside Kiro

Ask Kiro what is vulnerable, fix it with proof, and open the pull request without leaving the IDE.

| Piece | Where | What it does |
|---|---|---|
| **Kiro Power** | [`powers/arachne`](powers/arachne) | Powers panel → Add Custom Power → import from folder or GitHub. Brings the MCP server, two skills and proof-first steering to any project |
| **Custom agent** | [`.kiro/agents/arachne-remediator.json`](.kiro/agents/arachne-remediator.json) | Triage first, fix only when asked. Only read tools are pre-approved |
| **Dependency guard hook** | [`.kiro/hooks/arachne-dependency-guard.json`](.kiro/hooks/arachne-dependency-guard.json) | Saving a manifest makes Kiro check the changed versions |
| **Workspace MCP config** | [`.kiro/settings/mcp.json`](.kiro/settings/mcp.json) | Token comes from `ARACHNE_TOKEN`, never from the file |

Full list of specs, steering and hooks: [`docs/KIRO.md`](docs/KIRO.md).

---

## Quick start

```bash
git clone https://github.com/aadhi0612/arachne-kiroween
cd arachne-kiroween
make setup    # creates .venv and installs dependencies
make demo     # runs the full pipeline on a fixture repo
make test     # pytest suite (~200 tests)
make eval     # evaluation harness report
```

**Local web preview** (landing page and docs):
```bash
cd remediation-framework/src/remediation/api/web
python3 -m http.server 8099
# open http://localhost:8099/public/index.html
```

---

## Connect from Kiro (MCP)

Create a token in the app (Dashboard > MCP access tokens), export it as `ARACHNE_TOKEN`, then add this to
`~/.kiro/settings/mcp.json` (or `.kiro/settings/mcp.json` for one project):

```json
{
  "mcpServers": {
    "arachne": {
      "url": "https://kiroween.withaadhi.com/mcp",
      "headers": { "Authorization": "Bearer ${ARACHNE_TOKEN}" }
    }
  }
}
```

`kiro-cli mcp add` has no header option, so edit the file. Check with `kiro-cli mcp list`, then `/mcp` inside
`kiro-cli chat`. In the IDE, approve `ARACHNE_TOKEN` when asked.

## Deployments

| Stack | Terraform | URL |
|---|---|---|
| Kiroween 2026 submission | `infra/kiroween` | https://kiroween.withaadhi.com |

It is a self-contained serverless stack: own Terraform state, Cognito pool, DynamoDB tables (`arachne-kiro-*`), secrets, CodeBuild project and API domain. Everything is serverless. Redeploy the Kiroween UI with `infra/kiroween/deploy.sh`; build and push the Lambda and job-runner images (`docker/Dockerfile.lambda`, `docker/Dockerfile.codebuild`) and run `terraform apply -var image_tag=<tag>` for the backend.

---

## What it does

```
advisory detected
       ↓
  planner  → picks the advisory + target package
       ↓
  resolver → lowest safe version (cooldown, major-bump gate)
       ↓
  patcher  → manifest diff + lockfile regen
       ↓
  gate 1: clean_room_reinstall
  gate 2: independent_rescan
  gate 3: build
  gate 4: test_delta           ← generated smoke tests run here
  gate 5: policy
       ↓
  (if gates fail) fixer agent → EditGate → retry
       ↓
  evidence bundle → Open PR → review and merge on your git platform
```

**Outcomes**: `verified` · `failed` · `unverifiable` · `needs_approval` · `no_fix_available` · `nothing_to_fix`

---

## Language support

| Language | Tier | Testbed result |
|---|---|---|
| Python (pip) | **1** | 7/9 match; 2 policy/env mismatches explained |
| JavaScript (npm, yarn) | **1** | 12/13 match |
| Go | **1** | 5/5 match |
| Java (Maven) | **1** | 4/5 match (no Gradle adapter) |
| Rust (Cargo) | **1** | 5/5 match |
| Ruby (Bundler) | **1** | 2/3 match (env: Ruby 3.3 / json gem) |
| .NET (NuGet) | **1** | 0/2 match without `--approve-majors`; 2/2 with it |
| Poetry | 2 | Static planning only |
| Meteor | 2 | npm-only path verified; real Meteor unverifiable |
| PHP (Composer) | 2 | Fixture defect; detection works |

**36 of 46 testbed cases match ground truth.** Every mismatch is explained in [`docs/testbed.md`](docs/testbed.md). 10 real PRs were opened against [`aadhi0612/vulnerabilities`](https://github.com/aadhi0612/vulnerabilities).

---

## Security model highlights

- **No credential passthrough**: sandbox jobs never receive git or cloud credentials.
- **LLM fixer is tool-free**: the agent emits JSON edits only; `EditGate` filters every output deterministically.
- **Postgres RLS (FORCE)** on all tenant tables; composite FKs prevent cross-tenant references.
- **Append-only audit log** with hash chain.
- **SSRF prevention**: HTTPS-only, port 443, IP-literal reject, hostname allowlist, DNS routing check.
- Full security model: [`docs/security.md`](docs/security.md)

---

## MCP server

Arachne exposes an MCP server so AI coding assistants can query vulnerabilities, propose fix versions, and trigger jobs without leaving the IDE.

**Tools**: `advisories_latest` · `advisories_search` · `advisory_explain` · `repos_affected` · `propose_version` · `job_status` · `fix_submit` · `pr_open`

MCP docs: [`docs/`](docs/) → MCP section

---

## Repository layout

| Path | Contents |
|---|---|
| `remediation-framework/src/remediation/` | Pipeline, gates, resolver, agents, API, MCP, UI |
| `enterprise-security-kb/` | Vuln DB, per-language packs, policy |
| `remediation-framework/tests/` | ~200 tests |
| `remediation-framework/evals/` | Eval harness and report |
| `docs/` | Full documentation |
| `.kiro/` | Kiro specs, hooks, and steering docs |
| `infra/terraform/` | AWS IaC (validated, not applied) |

---

## Kiro usage

Arachne is specified, steered and extended through Kiro: specs, steering, hooks, a custom agent, a Power and an MCP server. See [`docs/KIRO.md`](docs/KIRO.md) and [`SUBMISSION.md`](SUBMISSION.md).

---

## License

[Apache-2.0](LICENSE)
