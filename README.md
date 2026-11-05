# Remediation platform

Autonomous dependency-vulnerability remediation: finds vulnerable dependencies, picks a deterministically verified lowest-safe version,
validates it through five gates, and opens an evidence-backed PR after human approval. Local-tested only; not deployed.

- Start here: [docs/README.md](docs/README.md) (index)
- Run the demo: `make setup && make demo`
- Two top-level folders: `enterprise-security-kb/` (knowledge, per-language packs and advisories) and `remediation-framework/` (code, tests, migrations, mock registry data)
