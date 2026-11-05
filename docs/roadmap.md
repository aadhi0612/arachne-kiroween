# Roadmap (not built)
1. Run `mvn`, `go`, `cargo`, `composer`, `bundle`, `dotnet` and real Meteor in CI images and promote languages to tier 1 only with passing end-to-end runs.
2. Database-backed advisory store (query by package) instead of loading shards into memory.
3. Wire the AWS SQS -> Pipes -> Step Functions path to the Postgres worker; semaphore reconciler; sandbox end-to-end test (Fargate / Docker).
4. Real OIDC login for the Workbench; per-user RBAC.
5. Poetry/uv/yarn/pnpm; hash-pinned pip lockfiles.
6. Real-model evaluation (Anthropic/Bedrock) on real repos, reported separately from the mock-LLM harness.
7. Refresh the golden set with human review; extend golden rows to Go/Rust/PHP/Ruby/NuGet.
