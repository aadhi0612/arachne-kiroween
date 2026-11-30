# MVP pivot (2026-11-12, user directive)
User: "dont complicate stuffs build everything... build our selling point first and deploy the MVP and UI and everythign working and also the MCP then we will work one after one proceed now"

Decision: PAUSE the DynamoDB storage-layer plan (2026-11-11-aws-serverless-dynamodb-mcp.md) at Task 33 complete. Not abandoned, not wired to callers yet (Service/worker/MCP still use the ORIGINAL Postgres Database/Ledger from Tasks 1-10), so the app today still runs end-to-end on Postgres. Resume the DynamoDB migration as Phase 2 after the MVP is live, "one after one".

MVP = selling point demoable end to end:
1. UI: public scroll site + signed-in app (placeholder/drawn spider, swap later), connect a repo, see findings, trigger a fix, see the PR, see usage counter.
2. MCP: authenticated tool server exposing read (advisories/affected) + action (submit fix/open PR) tools, metered same as the UI.
3. Deploy: minimal AWS, fast — Aurora Serverless v2 (Postgres, not Dynamo, for MVP speed) + Fargate (API+worker) + existing devidp/Cognito for login + S3/CloudFront or Amplify for the static UI. Terraform validate+plan only until owner approves; no apply without showing the plan output.
4. End-to-end test against the deployed stack: login -> connect repo -> scan -> fix -> PR -> usage limit -> (MCP) same flow via a real MCP client.

Existing reusable code: remediation/service.py (find_affected/submit/execute_job/open_pr), remediation/mcp/server.py (114 lines, needs auth+tool list), remediation/api/ui.html (67 lines placeholder), remediation/devidp.py (dev OIDC), accounts/sessions (Tasks 1-9), approved mockup .../spider-scroll-story-v2.html (scratchpad, not in repo — copy it in).

## Status (2026-11-12)
- UI: done (cf61d56). Public page + signed-in app, placeholder spider, 6/6 new tests.
- MCP: done + fixed (6bdd750, e285d51, dd0ac43). Security review: no Critical; 2 Important fixed (event-loop blocking via threadpool, pre-auth per-IP rate limit) + minors (body cap, audit-before-validate, idempotency-after-auth). Idempotency fix also changed Service.submit's shared behavior (web API too): auth checked before idempotency lookup; only a quota refusal still returns the existing job (so a retry of an already-consumed use isn't blocked). Full suite 1378 passing, no regressions.
- Infra: Terraform validated (571549a, 89bdbd3), NOT applied. BLOCKED on: (1) user's domain name + whether it's in Route53 (asked, not yet answered), (2) Cognito wiring (ruled: email/password now, Google federation added later once a Google OAuth client exists), (3) unify UI+API+MCP behind one CloudFront/ALB host so the __Host-sid cookie works cross-component.
- DynamoDB Phase 2 (Tasks 25-33): paused per user directive, committed, not wired to any caller, no risk while paused.

## Infra pivot (2026-11-13): dropped Aurora/ECS for cost (bc66bb4)
Removed: VPC/subnets, ALB, ECS (API/worker/MCP services + cluster), ECR, Aurora/RDS, their alarms/EventBridge/SNS, DB secrets, the ALB-pointing apex record. Kept: Cognito, ACM cert + DNS (zone Z0755808VG3P6F2YAX3T), alert-only budget, secrets scaffolding. Cost now ~$2/mo idle.
Added: infra/mvp/amplify.tf (aws_amplify_app + aws_amplify_branch). Uses the classic access_token method with var.github_access_token (a GitHub PAT) — the existing PAT at ~/.config/remediation-ai/secrets/github_token works for this, no separate "install the GitHub App" console step needed for THIS config. Revoke/rotate the PAT after apply per the implementer's note (it lands in Terraform state).
CARRY to the Lambda/API-Gateway infra tasks (old plan Task 45, 55-61): the UI's JS calls the API via same-origin RELATIVE paths with __Host- prefixed cookies (file:line refs in .superpowers/mvp/infra-report.md) — __Host- cookies are origin-bound by spec and CANNOT work across Amplify's domain and a separate API Gateway domain. MUST unify under one hostname before this works (same CloudFront-style fix used earlier for ALB+UI, now needed for Amplify+API Gateway): one CloudFront distribution, or Amplify rewrites, routing /api* and /mcp* to API Gateway and everything else to the Amplify-built static site, all under arachne.withaadhi.com. Do NOT consider the UI "working" against the new backend until this is done.
BLOCKED on: branch `feature/accounts-billing-scm-ui` has never been pushed to origin (git@github.com-account1:aadhi0612/remediation-ai.git) — Amplify builds from GitHub, so it can't build anything until pushed. Asking owner before pushing (push only on request).
