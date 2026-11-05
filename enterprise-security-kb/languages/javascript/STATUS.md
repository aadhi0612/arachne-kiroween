# javascript: Tier 1 (npm, yarn classic); Meteor Tier 2

**Verified:** npm: 11 cases and yarn classic 1.22: 2 cases verified end to end on the testbed against the real npm registry (PRs #2-#5). Meteor: plain-npm run of the pure-Node helper verified (PR #6, labelled low confidence); the REAL Meteor toolchain image runs but the case ends unverifiable (project pins METEOR@2.13.3 whose npm cannot read a lockfileVersion 3 lock).

**Not verified / not done:** pnpm not implemented; Meteor itself has no passing end-to-end run; Atmosphere packages are reported as not covered.

See [docs/testbed.md](../../../docs/testbed.md) for the run, the table and the PR links.
