"""AWS Lambda entrypoint for background work (scheduled by EventBridge, or queue-triggered): reaps, then DISPATCHES fix
jobs to CodeBuild. It never executes a job: no Service.execute_job, no pipeline, no sandbox in this process (spec 4.3,
Appendix C; Lambda cannot restrict which registries a job's install scripts reach). Do not add a Worker.run_once call
here: tests/test_codebuild_dispatch.py asserts this module cannot reach execute_job.

`handler(event, context) -> {"jobs_dispatched": n}`: every call first reaps expired job leases and releases stale usage
reservations (which runs the billing sweep), even on an empty queue, then claims and starts up to `max_jobs` (event,
else WORKER_MAX_JOBS_PER_INVOCATION, default 5) CodeBuild builds of FIX_JOB_PROJECT (required: import fails without
it), never more than the project's free build slots (FIX_JOB_MAX_BUILDS = its concurrent_build_limit; jobs over
it stay queued). A StartBuild failure fails that job back to the queue with backoff and ends the pass.

Bootstrap (the Service and its store) runs once per execution environment at import, as in lambda_entry.
NOT WIRED YET: no function or schedule invokes it (infra/mvp/codebuild.tf creates the dispatcher role only).
"""
from __future__ import annotations

import os

from .bootstrap import build_service
from .dispatcher import DEFAULT_DISPATCH_LEASE, CodeBuildDispatcher
from .obs import setup_logging

setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
dispatcher = CodeBuildDispatcher(build_service(), os.environ.get("FIX_JOB_PROJECT", ""),
                                 lease_seconds=int(os.environ.get("DISPATCH_LEASE_SECONDS", str(DEFAULT_DISPATCH_LEASE))),
                                 max_builds=int(os.environ.get("FIX_JOB_MAX_BUILDS", "0")))
MIN_REMAINING_MS = 10_000      # a dispatch is a claim + one StartBuild call: seconds, not minutes


def handler(event, context) -> dict:
    event = event if isinstance(event, dict) else {}
    max_jobs = int(event.get("max_jobs") or os.environ.get("WORKER_MAX_JOBS_PER_INVOCATION", "5"))
    dispatcher.reap()
    room = dispatcher.capacity()            # project full: leave jobs queued (a rejected StartBuild costs an attempt)
    if room is not None:
        max_jobs = min(max_jobs, room)
    sent = 0
    while sent < max_jobs:
        if context is not None and context.get_remaining_time_in_millis() < MIN_REMAINING_MS:
            break
        if dispatcher.dispatch_one() != "dispatched":
            break
        sent += 1
    return {"jobs_dispatched": sent}
