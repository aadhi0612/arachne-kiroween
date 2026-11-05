# javascript: Tier 1 (npm); Meteor = Tier 2 (experimental, shim-tested)

**Verification:** npm verified end to end; Meteor flow verified ONLY via a shim

**What exists:** npm: `npm ci` clean-room via hermetic registry, `node --test` TAP baseline/after, `npm ls` rescan, lockfile update, overrides for transitive. Golden: 22 cross-checked GHSA records. Meteor (assumption from a user remark): `.meteor/` detection, `meteor npm` commands, Atmosphere packages reported as not covered, missing binary => unverifiable. Seeded repos: npm-templ, npm-http-major, meteor-app.

**Not verified / not done:** The real `meteor` binary was never run (not installed; installer not fetched). yarn/pnpm not implemented. Meteor test output without TAP is reduced to one pseudo-test (weaker test delta).
