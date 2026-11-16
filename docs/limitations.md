# Limitations and unverified assumptions

- **Languages**: see [languages](languages.md) and [testbed](testbed.md). Tier 1 claims rest on one external 46-case run with the DETERMINISTIC resolver and the MOCK LLM; the agent path against a real model is unverified. PHP and Meteor have no passing end-to-end run; Gradle and Poetry are unsupported/untested; Poetry/uv/pnpm/hashes not implemented.
- **Generated tests are deterministic smoke tests, not behavioural coverage**: installed version, importability and (Python/JS) used-symbol presence. Only the generated Python, Node and Go paths were executed here; Rust and Ruby templates are golden-tested but never run (no cargo/ruby). Maven, Composer and NuGet have no generator. LLM-written tests are a later option, not built.
- **LLM patching of first-party code is low-confidence** and always labelled so; the mock demonstrates the mechanism, not that a real model fixes real breakage.
  `AnthropicLLM` and `BedrockLLM` exist behind the interface; Anthropic's request shape is unit-tested with a mock transport, **Bedrock and live calls were never run**.
- **Never run**: a real LLM (Anthropic/Bedrock), a real IdP/JWKS fetch (tests use static JWKS), the compose stack, AWS (validate-only). Run for real in the testbed iteration: the GitHub adapter (10 PRs through the guard), the Docker sandbox with the egress-allowlisting proxy, and real mvn/cargo/bundler/dotnet/go/yarn/poetry-static runs.
  (`docker-compose config` validates and the image builds and imports its modules with `--network none`; the stack itself was never started; the image ships Node 18 from Debian while tests ran on Node 22), the PKCE login in the UI (the UI takes a pasted bearer token; no OIDC login flow is implemented), AWS (validated with `terraform validate` only).
- Fixture packages are fictional; real registries have transitive graphs, native builds, post-install scripts (disabled via `--ignore-scripts`) and flaky tests that the 5 repos do not exercise.
- Vendor benchmark numbers (e.g. "plain bump solves ~47% of upgrade tasks", "builds green ~93%") are **not claims about this system**; this repo's numbers come only from its own eval.
- Step Functions semaphore can leak a slot if an execution is killed between Acquire and Release; a reconciler is not built. The API has no app-level rate limit (API Gateway throttles in IaC).
- Terraform uses deprecated inline IAM `inline_policy` blocks; RDS/VPC are minimal; the SQS->Pipe->SFN message contract (`tenant_id`, `job_id`) is not wired to the Postgres worker (the AWS path would need the sandbox container to call back; only the Postgres-queue path is tested).
- **Live sync**: the sync workflow/PR step never ran on GitHub; GraphQL unit tests use synthetic responses shaped from the schema (one live read-only smoke run succeeded); EPSS is filtered to CVEs in the dataset; synced shards are held in memory. See [sync](sync.md).
- **Meteor** support rests on an assumption about the user's request and was tested only with a shim.
- Open Knowledge Format is not built around; `packs.export_okf` is a trivial exporter only.
- No pagination, no per-user RBAC beyond scopes, no UI e2e browser test.
