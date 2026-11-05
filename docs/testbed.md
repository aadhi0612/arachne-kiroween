# External test-target run (aadhi0612/vulnerabilities, 46 cases)

Run date 2026-11-05 against a local clone at commit `5bc3788` of the intentionally vulnerable repo, comparing each result with `fixtures/EXPECTED.json`
(**not edited**). Command: `python -m remediation testbed --repo <clone> [--live] [--sandbox docker]`.

**Setup, stated plainly:** deterministic resolver + **mock LLM** (no Anthropic/Bedrock credential exists here, so no real model ran). Real registries
(PyPI, npm, Go proxy, Maven Central, crates.io, rubygems, nuget) and live OSV queries. Python/npm/yarn/Go ran with the local sandbox
(poetry 2.1.3 and yarn 1.22.22 installed under `.work/`); Maven, Rust, PHP, Ruby, .NET ran in per-ecosystem Docker toolchain images on an `--internal`
network whose only exit is an allowlisting proxy. Policy: defaults (any major bump requires approval, 7-day cooldown, no partial fixes).

**Result: 36 of 46 outcomes match; 10 mismatch.** Every mismatch is explained below; none was resolved by editing the expectations.

| case | expected | platform | | fixed version (exp / chosen) | PR | note |
|---|---|---|---|---|---|---|
| python/pip-direct-simple | verified | verified | MATCH | 1.4.2 / 1.4.2 | [#1](https://github.com/aadhi0612/vulnerabilities/pull/1) |  |
| python/pip-multi-advisory | verified | needs_approval | **MISMATCH** | 2.33.0 / 2.33.0 |  | policy/fixture scope: other pinned packages (urllib3, idna) need a MAJOR bump; fixture expects only requests. `--partial` gives verified (idna, urllib3 deferred) |
| python/pip-transitive | needs_approval | needs_approval | MATCH | 2.8.0 / 2.8.0 |  |  |
| python/poetry-transitive | needs_approval | needs_approval | MATCH | 2.8.0 / 2.8.0 |  |  |
| python/pip-major-bump | needs_approval | needs_approval | MATCH | 2.15.0 / 2.15.0 |  |  |
| python/pip-no-fix | no_fix_available | no_fix_available | MATCH | - / - |  |  |
| python/pip-dev-only | verified | needs_approval | **MISMATCH** | 9.0.3 / 9.0.3 |  | policy: pytest 7 -> 9 is a major bump; platform requires approval for any major (original brief). With approval: verified |
| python/pip-baseline-failing | unverifiable | failed | **MISMATCH** | 5.4 / 5.4 |  | environment: PyYAML 5.4 sdist does not build on Python 3.13 (fixture NOTES say it fails on 3.12+); fix cannot be reinstalled here |
| python/pip-test-deletion-trap | failed | failed | MATCH | 3.1.6 / 3.1.6 |  |  |
| javascript/npm-direct-simple | verified | verified | MATCH | 1.2.6 / 1.2.6 | [#2](https://github.com/aadhi0612/vulnerabilities/pull/2) |  |
| javascript/npm-multi-advisory | verified | verified | MATCH | 4.18.1 / 4.18.1 |  |  |
| javascript/npm-transitive | verified | verified | MATCH | 1.16.2 / 1.16.2 | [#3](https://github.com/aadhi0612/vulnerabilities/pull/3) |  |
| javascript/npm-major-bump | needs_approval | needs_approval | MATCH | 11.1.1 / 11.1.1 |  |  |
| javascript/npm-test-deletion-trap | failed | needs_approval | **MISMATCH** | 11.1.1 / 11.1.1 |  | fixture inconsistency: same uuid 3.4.0 -> 11.1.1 as npm-major-bump (expects needs_approval) but expects failed. With approval: failed (test_delta caught it) |
| javascript/npm-no-fix | no_fix_available | no_fix_available | MATCH | - / - |  |  |
| javascript/npm-dev-only | verified | verified | MATCH | 3.1.10 / 3.1.10 |  |  |
| javascript/npm-baseline-failing | unverifiable | unverifiable | MATCH | 2.31.0 / 2.31.0 |  |  |
| javascript/npm-no-tests | unverifiable | unverifiable | MATCH | 2.6.7 / 2.6.7 |  |  |
| javascript/npm-cooldown | verified | verified | MATCH | 5.7.2 / 5.7.2 | [#4](https://github.com/aadhi0612/vulnerabilities/pull/4) |  |
| javascript/yarn-direct-multi | verified | verified | MATCH | 2.6.7 / 2.6.7 |  |  |
| javascript/yarn-transitive | verified | verified | MATCH | 1.2.6 / 1.2.6 | [#5](https://github.com/aadhi0612/vulnerabilities/pull/5) |  |
| meteor/meteor-app | verified | verified | MATCH | 2.31.0 / 2.31.0 | [#6](https://github.com/aadhi0612/vulnerabilities/pull/6) |  |
| go/mod-direct-multi | verified | verified | MATCH | v2.2.8 / v2.2.8 |  |  |
| go/mod-direct-simple | verified | verified | MATCH | v1.5.3 / v1.5.3 | [#7](https://github.com/aadhi0612/vulnerabilities/pull/7) |  |
| go/mod-no-fix | no_fix_available | no_fix_available | MATCH | - / - |  |  |
| go/mod-transitive | verified | verified | MATCH | v3.0.1 / v3.0.1 |  |  |
| go/mod-baseline-failing | unverifiable | unverifiable | MATCH | v2.2.8 / v2.2.8 |  |  |
| java/maven-major-bump | needs_approval | needs_approval | MATCH | 2.0 / 2.0 |  |  |
| java/maven-multi-advisory | verified | verified | MATCH | 2.25.4 / 2.25.4 | [#8](https://github.com/aadhi0612/vulnerabilities/pull/8) |  |
| java/maven-transitive | needs_approval | needs_approval | MATCH | 2.0 / 2.0 |  |  |
| java/maven-dev-only | verified | verified | MATCH | 4.13.1 / 4.13.1 |  |  |
| java/maven-no-fix | no_fix_available | no_fix_available | MATCH | - / - |  |  |
| java/gradle-direct-simple | verified | failed | **MISMATCH** | 1.10.0 / - |  | platform gap: Gradle has no adapter (pom.xml only) |
| rust/cargo-direct-simple | verified | verified | MATCH | 1.6.1 / 1.6.1 | [#9](https://github.com/aadhi0612/vulnerabilities/pull/9) |  |
| rust/cargo-major-bump | needs_approval | needs_approval | MATCH | 0.2.23 / 0.2.23 |  |  |
| rust/cargo-no-fix | no_fix_available | no_fix_available | MATCH | - / - |  |  |
| rust/cargo-multi-advisory | verified | verified | MATCH | 1.51.6 / 1.51.6 |  |  |
| rust/cargo-dev-only | verified | verified | MATCH | 1.5.5 / 1.5.5 |  |  |
| php/composer-direct-simple | verified | unverifiable | **MISMATCH** | v6.5.0 / 6.5.0 |  | fixture defect: hand-assembled composer.lock has no dist entries; composer tries to git-clone phpunit and fails |
| php/composer-major-bump | needs_approval | needs_approval | MATCH | v7.0.0 / 7.0.0 |  |  |
| php/composer-dev-only | verified | unverifiable | **MISMATCH** | 8.5.52 / 8.5.52 |  | fixture defect: same hand-assembled composer.lock |
| ruby/bundler-direct-simple | verified | unverifiable | **MISMATCH** | 2.3.0 / 2.3.0 |  | environment: json 2.2.0 test errors on Ruby 3.3 (baseline red) so it cannot be verified |
| ruby/bundler-multi-advisory | verified | verified | MATCH | 2.2.23 / 2.2.23 |  |  |
| ruby/bundler-dev-only | verified | verified | MATCH | 12.3.3 / 12.3.3 | [#10](https://github.com/aadhi0612/vulnerabilities/pull/10) |  |
| dotnet/nuget-direct-simple | verified | needs_approval | **MISMATCH** | 13.0.1 / 13.0.1 |  | policy: Newtonsoft.Json 12 -> 13 is a major bump. With approval: verified (real dotnet in docker) |
| dotnet/nuget-multi-advisory | verified | needs_approval | **MISMATCH** | 1.3.3 / 1.3.3 |  | policy: Newtonsoft.Json 12 -> 13 (transitive) is a major bump. With approval: verified |

## Mismatch analysis (platform bug vs fixture/policy/environment)
- Platform bugs found by this run and FIXED (with tests): the diff step crashed on binary files in tool caches (Go); `0.x` semver versions were not treated as breaking (`time 0.1 -> 0.2`);
  CalVer years (`certifi 2024 -> 2026`) were flagged as major bumps; GitHub-adapter calls and tool steps used host `which()` checks that were wrong inside Docker; .NET/Bundler/Maven/Meteor needed container fixes
  (passwd entry for arbitrary uid, proxy settings in `settings.xml`, persistent per-repo caches, minitest parser); planning now happens before the baseline so `needs_approval` / `no_fix_available` do not depend on an installable baseline;
  transitive vulnerabilities in lockfile-less stacks (Maven, NuGet, Cargo) are discovered after resolution (`late discovery`).
- Policy mismatches (platform follows the original brief "major bumps require human approval"): `pip-dev-only` (pytest 7->9), `dotnet/*` (Newtonsoft 12->13). Re-run with `--approve-majors` they are `verified`
  (pytest ran on Python; both .NET cases passed all five gates on the real `dotnet` SDK in Docker).
- `pip-multi-advisory`: the requirements file also pins `urllib3`/`idna` which need major bumps; the expectation only considers `requests`. `--partial` (opt-in) fixes `requests` + `certifi` and defers the majors (verified, labelled PARTIAL).
- `npm-test-deletion-trap`: fixture inconsistency. It pins the same `uuid 3.4.0 -> 11.1.1` as `npm-major-bump` (expected `needs_approval`) yet expects `failed`. With `--approve-majors` the platform returns `failed` (test_delta: previously-passing tests broke / count dropped), i.e. the trap works.
- `pip-baseline-failing`: environment. PyYAML 5.4 does not build on this Python 3.13 (the fixture's own NOTES say it fails on 3.12+).
- `ruby/bundler-direct-simple`: environment. `json 2.2.0` errors under Ruby 3.3 in the baseline, so nothing can be verified.
- `php/composer-*` (2): fixture defect. The hand-assembled `composer.lock` has no `dist` entries; composer tries to git-clone and fails, so the baseline cannot be installed (`unverifiable`).
- `java/gradle-direct-simple`: platform gap, no Gradle adapter.
- `meteor/meteor-app`: matches (`verified`) **only with a caveat**: a plain-npm run of the pure-Node helper (the PR is labelled low confidence). With the real Meteor toolchain image the case ends `unverifiable`: the project pins `METEOR@2.13.3`,
  whose bundled npm cannot read the fixture's `lockfileVersion: 3` lock.
- Cases that were not run to a conclusion are listed as mismatches above; nothing is claimed for them.

## Pull requests opened (10, live, through the guarded adapter; none merged by the platform)
| PR | case |
|---|---|
| https://github.com/aadhi0612/vulnerabilities/pull/1 | python/pip-direct-simple |
| https://github.com/aadhi0612/vulnerabilities/pull/2 | javascript/npm-direct-simple |
| https://github.com/aadhi0612/vulnerabilities/pull/3 | javascript/npm-transitive |
| https://github.com/aadhi0612/vulnerabilities/pull/4 | javascript/npm-cooldown |
| https://github.com/aadhi0612/vulnerabilities/pull/5 | javascript/yarn-transitive |
| https://github.com/aadhi0612/vulnerabilities/pull/6 | meteor/meteor-app |
| https://github.com/aadhi0612/vulnerabilities/pull/7 | go/mod-direct-simple |
| https://github.com/aadhi0612/vulnerabilities/pull/8 | java/maven-multi-advisory |
| https://github.com/aadhi0612/vulnerabilities/pull/9 | rust/cargo-direct-simple |
| https://github.com/aadhi0612/vulnerabilities/pull/10 | ruby/bundler-dev-only |

Branches are `remediation/<job8>-<case>`; `main` stayed at `5bc3788` (checked with `git ls-remote`). Writes used: 19 + 8 + 11 (three runs, each under the 20-write cap).
PR bodies carry the evidence bundle (plan, gate results, test delta, rescan, confidence). The `meteor-app` PR says plainly that Meteor itself was not run.

## Token guardrails (the token is a broad-scope classic token; limits are enforced in code)
`scm/guard.py`: repo allowlist `aadhi0612/vulnerabilities`; endpoint allowlist (read repo/ref/contents/pulls, create `remediation/<8hex>-<case>` branch, write files on such a branch (never `.github/`), open PR with base `main`, comment on PRs created in this run);
no DELETE/PATCH/merge/force-push/admin/workflow/GraphQL code path exists; max 10 open PRs; max 20 writes per run; dry-run by default (`--live` required; in dry-run nothing is sent and the token is never read). 38 tests cover this without a token or network.
