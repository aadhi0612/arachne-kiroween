# Languages and tiers

Each tier statement below is limited to what the tests in this repo actually exercised. Per-language detail: `enterprise-security-kb/languages/<lang>/STATUS.md`.

| Language / stack | Tier | Evidence (external testbed run, 2026-11-05; see [testbed](testbed.md)) |
|---|---|---|
| Python (pip) | **1** | 9 cases, real PyPI; verified / needs_approval / no-fix / trap caught; PR #1 |
| Poetry | 2 (experimental) | static planning only; `poetry install` blocked by the fixture's Python <3.13 constraint |
| JavaScript (npm, yarn classic) | **1** | 11 npm + 2 yarn cases, real npm registry; PRs #2-#5 |
| Meteor | 2 (experimental) | plain-npm helper run verified (PR #6, low confidence); real Meteor image runs but case is unverifiable (METEOR@2.13.3 npm vs lockfile v3). Assumption flagged below |
| Go | **1** | 5 cases, real go + proxy.golang.org; PR #7 |
| Java (Maven) | **1** | 5 cases with real mvn in Docker; PR #8. **Gradle: unsupported** |
| Rust (Cargo) | **1** | 5 cases with real cargo in Docker; PR #9 |
| Ruby (Bundler) | **1** | 2 of 3 verified with real bundler in Docker (third: baseline red on Ruby 3.3); PR #10 |
| .NET (NuGet) | **1 (with approved major)** | both cases pass all gates only when Newtonsoft 12->13 is approved; default stops at needs_approval |
| PHP (Composer) | 2 (experimental) | no end-to-end pass: testbed composer.lock is hand-assembled and not installable |
| Dart/Pub, Swift, Erlang/Elixir (Hex), GitHub Actions | 3 | detection only |

Tier 1 here means: at least one real fix passed all five gates with the real toolchain against the real registry, and the non-fix outcomes were classified correctly.
It does NOT mean the agent (LLM) path was exercised: every run used the deterministic resolver and the mock LLM.

For every stack, a missing toolchain makes the clean-room gate return `unverifiable` with the reason; it never reports a pass.
The eval harness skips non-stable or toolchain-less repos and lists them under "Not evaluated".

## Meteor: assumption flagged
The user's message said "we can also do meteor run cli command". This was **interpreted** as "treat Meteor as a supported stack". It may not be what was meant.
`meteor run` starts a dev server, so it is never used as a gate. Meteor's docs list `meteor test-packages` for package tests (there is no `meteor test`
command used here); the adapter runs `meteor npm test` when `package.json` declares a test script. Atmosphere packages (`meteor add`, `meteor list`,
`meteor update --packages-only`) are not in OSV/GHSA, so they are listed under `not_covered` in the evidence rather than ignored.

## Version comparison
npm, Go and Cargo use semver; PyPI uses PEP 440; Maven, Composer, RubyGems and NuGet use an approximate numeric+qualifier comparator (`LooseVer`)
that is not a faithful implementation of each scheme.

## New-project scaffolding
Every language with a pack in `enterprise-security-kb/languages/` (except `github-actions`, a CI format rather than a project language) can
also be used to start a project that has no repository yet: the Connect view's "Start a new project" card, or `POST /v1/scaffold` and
`POST /v1/scaffold/zip` (code: `remediation/scaffold.py`, `api/scaffold_routes.py`). It generates only the dependency manifest
(`requirements.txt`, `package.json`, `pom.xml`, `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile`, `<project>.csproj`, `pubspec.yaml`,
`Package.swift`, `rebar.config`), a README that says why each package is pinned, and a `.gitignore`; Rust and Swift also get a comment-only
source placeholder because their toolchains refuse an empty package. A package without a version is resolved to the newest release no known
advisory affects (the resolver's version logic, advisory store and 7-day cooldown). With no version data (registry unreachable, Swift,
which has no registry client) it is left unpinned and the README says so. Any other language is a 422 "language not supported yet" that lists
the supported ones. A test asserts the KB language directories and the generator registry stay in step.
