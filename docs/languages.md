# Languages and tiers

Each tier statement below is limited to what the tests in this repo actually exercised. Per-language detail: `enterprise-security-kb/languages/<lang>/STATUS.md`.

| Language / stack | Tier | What is verified | What is NOT verified |
|---|---|---|---|
| Python (pip) | **1** | End to end against a hermetic mirror with real pip: clean-room venv, pytest delta, installed-tree rescan, policy, approval gate | Poetry, uv, hash pinning; real PyPI |
| JavaScript (npm) | **1** | End to end with real npm: `npm ci`, lockfile update, `node --test`, `npm ls` rescan | yarn, pnpm; real npm registry |
| Meteor | 2 (experimental) | Detection, `meteor npm ...` command flow via a **shim**, Atmosphere packages reported as not covered, missing binary => unverifiable, `meteor run` never invoked | The real `meteor` binary has never been run |
| Java (Maven) | 2 (experimental) | pom parsing/patching, Maven metadata client, dependency:list and surefire parsers, 1 golden advisory | **No `mvn` command has ever run** (not installed; the download was blocked in this session). Tier 1 is therefore NOT claimed |
| Go | 2 (experimental) | go.mod parse/patch, proxy client, `go test -json` parser | No `go` command run by tests (binary exists locally, no hermetic proxy wired) |
| Rust (Cargo) | 2 (experimental) | Cargo.toml/lock parse/patch, crates.io client | cargo never run |
| PHP (Composer) | 2 (experimental) | composer.json/lock parse/patch, Packagist client | composer never run |
| Ruby (Bundler) | 2 (experimental) | Gemfile/lock parse/patch, RubyGems client | bundler never run |
| .NET (NuGet) | 2 (experimental) | csproj parse/patch, NuGet client, TRX parser | dotnet never run |
| Dart/Pub, Swift, Erlang/Elixir (Hex), GitHub Actions | 3 | Detection only | Everything else |

For every tier-2 stack, a missing toolchain makes the clean-room gate return `unverifiable` with the reason; it never reports a pass.
The eval harness skips non-stable or toolchain-less repos and lists them under "Not evaluated".

## Meteor: assumption flagged
The user's message said "we can also do meteor run cli command". This was **interpreted** as "treat Meteor as a supported stack". It may not be what was meant.
`meteor run` starts a dev server, so it is never used as a gate. Meteor's docs list `meteor test-packages` for package tests (there is no `meteor test`
command used here); the adapter runs `meteor npm test` when `package.json` declares a test script. Atmosphere packages (`meteor add`, `meteor list`,
`meteor update --packages-only`) are not in OSV/GHSA, so they are listed under `not_covered` in the evidence rather than ignored.

## Version comparison
npm, Go and Cargo use semver; PyPI uses PEP 440; Maven, Composer, RubyGems and NuGet use an approximate numeric+qualifier comparator (`LooseVer`)
that is not a faithful implementation of each scheme.
