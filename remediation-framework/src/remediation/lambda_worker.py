"""AWS Lambda entrypoint for background work: the unit a scheduled (EventBridge) or queue-triggered Lambda invokes in
place of `worker.py`'s `run_forever` poll loop, which has nothing to run it on Lambda. NOT WIRED YET: no function,
schedule or trigger invokes it (a later task adds them; same image, command override
`remediation.lambda_worker.handler`).

`handler(event, context) -> {"jobs_run": n}`: up to `max_jobs` (event, else WORKER_MAX_JOBS_PER_INVOCATION, default 1)
calls of `Worker.run_once()`. Every call, even on an empty queue, first reaps expired job leases and releases stale
usage reservations, and that usage reap runs the billing sweep (`Service.reap_usage` -> `BillingService.sweep`); so a
schedule of one invocation a minute keeps the reaper and sweep running with no job traffic. A new job is only claimed
while at least WORKER_JOB_BUDGET_SECONDS (default 300) of the invocation remain; a job the invocation's timeout cuts
off loses its lease and is retried by the queue like any crashed worker's job.

Bootstrap (the Service and its store) runs once per execution environment at import, as in lambda_entry.
"""
from __future__ import annotations

import os

from .bootstrap import build_service
from .obs import setup_logging
from .worker import Worker

setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
if os.environ.get("WORKSPACE_ROOT"):     # Lambda's /tmp starts empty in every new execution environment
    os.makedirs(os.environ["WORKSPACE_ROOT"], exist_ok=True)
# usage_reap_every=0: each scheduled invocation reaps; the interval only made sense for a tight poll loop
worker = Worker(build_service(), worker_id="lambda-" + os.environ.get("AWS_LAMBDA_LOG_STREAM_NAME", str(os.getpid())),
                lease_seconds=int(os.environ.get("LEASE_SECONDS", "300")), usage_reap_every=0)


def handler(event, context) -> dict:
    event = event if isinstance(event, dict) else {}
    max_jobs = int(event.get("max_jobs") or os.environ.get("WORKER_MAX_JOBS_PER_INVOCATION", "1"))
    budget_ms = int(os.environ.get("WORKER_JOB_BUDGET_SECONDS", "300")) * 1000
    ran = 0
    while ran < max_jobs:
        if context is not None and context.get_remaining_time_in_millis() < budget_ms:
            break
        if not worker.run_once():
            break
        ran += 1
    return {"jobs_run": ran}
