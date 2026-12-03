---
name: fix-and-open-pr
description: Run an Arachne fix job, check the five gates and open a pull request. Uses one monthly fix allowance per pull request.
---
# Fix and open a pull request
1. Confirm the developer wants a fix. `fix_submit` reserves one use of the monthly allowance.
2. Call `fix_submit` with the `project_id` and a new `idempotency_key` (at least 8 characters).
3. Poll `job_status` until the job is done. Fix jobs take minutes.
4. If it needs approval, ask the developer to approve in the web app, then check the status again.
5. Show every gate result. Stop if the outcome is not `verified`.
6. When the developer asks, call `pr_open` with the `job_id` and give back the pull request link.
