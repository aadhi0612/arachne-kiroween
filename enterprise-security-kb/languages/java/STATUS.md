# java: Tier 1 (Maven); Gradle unsupported

**Verified:** Real `mvn` 3.9.9 / JDK 17 in the Docker toolchain image behind the egress allowlist: multi-advisory and dev-only verified (PR #8), major + transitive correctly needs_approval (transitive found via late discovery from `dependency:list`), no-fix reported.

**Not verified / not done:** Gradle has no adapter (gradle-direct-simple fails). Maven Central exposes no publish time so cooldown is not enforced.

See [docs/testbed.md](../../../docs/testbed.md) for the run, the table and the PR links.
