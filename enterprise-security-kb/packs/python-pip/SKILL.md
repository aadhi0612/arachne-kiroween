---
name: python-pip-remediation
description: Facts for fixing vulnerable pip dependencies in repos with a pinned requirements.txt. Load only when remediating pip projects.
---
Only facts the agent cannot infer from the repo. Everything else: use the repo itself.
- Lockfile equals pinned `requirements.txt`; change the `==` pin, never loosen to a range.
- Transitive dep: append an exact pin line (see data.yaml `override_mechanics`).
- Tests: `python -m pytest -q`. A fix is not verified if the test count drops or tests become skipped.
- Known breaking changes per package/version are in `data.yaml`; apply listed REWRITE lines to first-party code only.
- Never edit tests to make them pass.
