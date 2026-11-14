"""AWS Lambda entrypoint for ALL background work (infra/mvp/worker.tf: EventBridge Scheduler invokes it with
`{"units": [...]}`). It reaps, runs the system sweeps, and DISPATCHES fix jobs to CodeBuild. It never executes a job:
no Service.execute_job, no pipeline, no sandbox in this process (spec 4.3, Appendix C; Lambda cannot restrict which
registries a job's install scripts reach). Do not add a Worker.run_once call here: tests/test_codebuild_dispatch.py
asserts this module cannot reach execute_job.

Units (each runs in its own try/except: one failing never stops the others; the handler raises UnitsFailed AFTER
every requested unit ran, so the Lambda Errors metric sees it):
  reap_jobs          expired job leases back to the queue, or dead (queue lease conditions guard every move)
  dispatch           claim + StartBuild up to min(max_jobs, the project's free build slots)
  usage_reaper       stale usage reservations released (never one whose job is queued or holds a live lease)
  billing_sweep      plans past grace / paid period reverted to Hatchling
  finish_deletions   account deletions whose cleanup a crash interrupted
  audit_anchor       each audit chain's head written to the blob store (skipped while no BLOB_BUCKET is configured)
No `units` in the event = TICK (reap_jobs, dispatch).

Configuration: FIX_JOB_PROJECT (required: import fails without it), FIX_JOB_MAX_BUILDS, DISPATCH_LEASE_SECONDS,
WORKER_MAX_JOBS_PER_INVOCATION (default 5). Ruling 31 (per-job tenant-scoped build credentials) is still OPEN.
Bootstrap (the Service and its store) runs once per execution environment at import, as in lambda_entry.
"""
from __future__ import annotations

import datetime as dt
import logging
import os

from . import obs
from .bootstrap import build_service
from .dispatcher import DEFAULT_DISPATCH_LEASE, CodeBuildDispatcher
from .obs import setup_logging
from .store.scopes import SystemScope

log = logging.getLogger("remediation.lambda_worker")
UTC = dt.timezone.utc
TICK = ("reap_jobs", "dispatch")
UNITS = ("reap_jobs", "dispatch", "usage_reaper", "billing_sweep", "finish_deletions", "audit_anchor")
MIN_REMAINING_MS = 10_000      # a dispatch is a claim + one StartBuild call: seconds, not minutes


class UnitsFailed(RuntimeError):
    """Raised after every requested unit ran, naming the ones that failed (details are in the log)."""


setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
dispatcher = CodeBuildDispatcher(build_service(), os.environ.get("FIX_JOB_PROJECT", ""),
                                 lease_seconds=int(os.environ.get("DISPATCH_LEASE_SECONDS", str(DEFAULT_DISPATCH_LEASE))),
                                 max_builds=int(os.environ.get("FIX_JOB_MAX_BUILDS", "0")))


def _dispatch(event, context) -> int:
    max_jobs = int(event.get("max_jobs") or os.environ.get("WORKER_MAX_JOBS_PER_INVOCATION", "5"))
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
    return sent


def _billing_sweep(event, context):
    svc = dispatcher.svc
    return "skipped: billing not configured" if svc.billing is None else svc.billing.sweep()


def _audit_anchor(event, context):
    svc = dispatcher.svc
    if svc.blobs is None:
        return "skipped: no blob store (BLOB_BUCKET unset)"
    from .store.audit_anchor import anchor_heads
    return anchor_heads(svc.storage.bind(SystemScope("audit-anchor")).audit, svc.blobs, dt.datetime.now(UTC))


RUNNERS = {
    "reap_jobs": lambda event, context: dispatcher.q.reap(),
    "dispatch": _dispatch,
    "usage_reaper": lambda event, context: dispatcher.svc.reap_usage(sweep_billing=False),
    "billing_sweep": _billing_sweep,
    "finish_deletions": lambda event, context: dispatcher.svc.storage.bind(
        SystemScope("account-deletions")).accounts.finish_deletions(),
    "audit_anchor": _audit_anchor,
}


def handler(event, context) -> dict:
    event = event if isinstance(event, dict) else {}
    units = event.get("units") or list(TICK)
    if isinstance(units, str):
        units = [units]
    results, failed = {}, []
    for name in units:
        run = RUNNERS.get(name)
        if run is None:
            failed.append(str(name)[:64])
            obs.log(log, logging.ERROR, "unknown worker unit", unit=str(name)[:64])
            continue
        try:
            results[name] = run(event, context)
        except Exception as e:      # failure-isolated: log it, run the rest, raise once at the end
            failed.append(name)
            obs.log(log, logging.ERROR, "worker unit failed", unit=name, error=type(e).__name__)
    out = {"units": results}
    if "dispatch" in results:
        out["jobs_dispatched"] = results["dispatch"]
    obs.log(log, logging.INFO, "worker pass", units=",".join(map(str, units)), failed=",".join(failed))
    if failed:
        raise UnitsFailed("worker units failed: " + ", ".join(failed))
    return out
