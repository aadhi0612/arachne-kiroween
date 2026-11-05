---
name: meteor-remediation
description: Facts for fixing vulnerable npm dependencies in Meteor apps (.meteor/ directory). ASSUMPTION - Meteor support was inferred from a user remark, not a spec.
---
- npm deps only: change with `meteor npm install`, reinstall with `meteor npm ci`; lockfile is package-lock.json.
- Tests: `meteor npm test` when package.json has a test script. There is no `meteor test` command; `meteor test-packages` is for package tests.
- NEVER use `meteor run` as a gate (starts a dev server).
- Atmosphere packages (`.meteor/versions`) are not covered by OSV/GHSA: report "not covered", do not guess versions. Update them with `meteor update --packages-only` only by a human.
- Never edit tests to make them pass.
