# Flake: test_worker_schedule.py::test_every_scheduled_unit_does_its_work

Base: 51a7a1af141d1ebf9de5583e4e0c79cef325c14c

## Verdict: (A) the test's assumption, not a worker bug

The backoff guess was wrong. The test uses `backoff_base=0`, and the doomed job (attempts 2 of 3) dies on its first claim.

The real cause is the per-tenant cap. All three queued jobs (leased, queued, doomed) belong to one tenant, whose
`max_concurrency` is 2 by default. The frozen clock gives all three the same `run_after`. `claim()` orders jobs by
`<run_after>#<job_id>`, so the random UUIDs decide the order. When doomed sorts last (about 1 run in 3), the other
two fill both slots and `claim()` skips the full tenant. Doomed is never claimed.

Probe with doomed forced last, three ticks:

- Every tick showed doomed `queued` with attempts 2 (never claimed).
- The tenant's `running` count stayed at 2.

With doomed forced first, it went `dead` on tick 0.

## Starvation check (B ruled out)

Doomed was put at the head of the queue with attempts 0. On tick 0 its StartBuild failed and the pass ended. `fail()`
requeued it at `run_after >= now`, behind the older backlog, and tick 1 dispatched both healthy jobs. A failing job
therefore delays the backlog by at most the rest of one pass, and it is dead-lettered at max_attempts. "A failure
ends a pass" is a bounded throughput cost, not a correctness bug. Production code is unchanged.

## Change (tests/test_worker_schedule.py only)

- **Main test:** now parametrized with doomed claimed first and last. The claim order is pinned by setting
  `run_after` and `GSI1SK` together, and the tenant gets 3 slots. It also asserts that the reserved use is released,
  not consumed.
- **New test, failing job at the head:** a job that keeps failing StartBuild requeues behind the backlog, the other
  jobs dispatch, and it is dead-lettered with its use released.
- **New test, full tenant (the old flake, made deterministic):** with the cap at 2 and doomed last, it stays queued
  with attempts 2 and its use still reserved. Once a slot frees, it goes dead and the use is released.

Result: the file passed 30 runs out of 30. Ruff reports 2 F811 findings on this file, the same 2 as on HEAD.
