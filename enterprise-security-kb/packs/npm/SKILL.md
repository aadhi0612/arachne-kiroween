---
name: npm-remediation
description: Facts for fixing vulnerable npm dependencies using package.json + package-lock.json. Load only when remediating npm projects.
---
- Lockfile is `package-lock.json`; update with `npm install --package-lock-only`, verify with `npm ci`.
- Transitive dep: add to `overrides` in package.json (see data.yaml).
- Tests: `node --test` or `npm test`; scripts are disabled in the sandbox (`--ignore-scripts`).
- Major bumps need human approval; list of known API changes is in `data.yaml`.
- Never edit tests to make them pass.
