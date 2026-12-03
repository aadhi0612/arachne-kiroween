# Kiro in Arachne

Everything listed here is a file in this repository.

## Specs (`.kiro/specs/`)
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

## Steering (`.kiro/steering/`)
`project-overview` is always included. `security-constraints`, `testing-standards`, `api-and-data-model` and
`infra-and-deployment` load when relevant; `landing-page` loads by file match.

## Hooks (`.kiro/hooks/`)
| Hook | Fires on | Does |
|---|---|---|
| `security-review` | before a file write | Checks the edit against the security constraints |
| `migration-safety-check` | before a file write | Checks database migrations |
| `lint-on-save` | Python save | Runs ruff |
| `docs-check-on-save` | docs page save | Rebuilds the docs |
| `test-after-task` | spec task finished | Runs the tests |
| `sast-on-session-start` | session start | Runs bandit |
| `arachne-dependency-guard` | manifest save | Asks Arachne about the changed versions |

## Custom agent (`.kiro/agents/arachne-remediator.json`)
Triage, then fix only on request. Read tools are pre-approved; `fix_submit` and `pr_open` always ask.

## Power (`powers/arachne/`)
An Agent Plugins package: `plugin.json`, `mcp.json`, two skills (`triage-vulnerabilities`,
`fix-and-open-pr`) and `dev.kiro/` instructions and steering. Import it from the Powers panel.

## MCP
Arachne is itself an MCP server with 9 tools. `.kiro/settings/mcp.json` connects this workspace to it.

## Property-based testing
Hypothesis tests cover the version comparator, the edit guard and the advisory parser
(`remediation-framework/tests/test_*_pbt.py`).

## Checks on these files
`remediation-framework/tests/test_kiro_assets.py` fails if the agent or skills name a tool the server does
not have, if a write tool is pre-approved, or if a Kiro file contains a token or a machine-specific path.
