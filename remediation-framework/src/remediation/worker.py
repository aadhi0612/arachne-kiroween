"""Worker loop: reap expired leases, claim with per-tenant cap, run, complete or fail-with-retry. The queue is the
store's JobQueue bound to SystemScope (claim and reap span every tenant); the job's own calls (heartbeat, complete,
fail) are checked against its tenant by the port."""
from __future__ import annotations
import logging, socket, os, threading, time
from . import obs
from .store.item.jobs import OversizedResult
from .store.scopes import SystemScope

log = logging.getLogger("remediation.worker")


class Worker:
    def __init__(self, service, worker_id=None, lease_seconds=300, poll=2.0, usage_reap_every=60.0, max_poll=None):
        self.svc, self.q = service, service.storage.bind(SystemScope("worker")).jobs
        self.id = worker_id or f"{socket.gethostname()}-{os.getpid()}"
        self.lease, self.poll = lease_seconds, poll
        # idle backoff: poll, 2*poll, 4*poll ... up to max_poll; back to poll as soon as a job is claimed
        self.max_poll = max(poll, float(max_poll if max_poll is not None else os.environ.get("WORKER_MAX_POLL_SECONDS", "60")))
        self.usage_reap_every, self._last_usage_reap = usage_reap_every, None

    def maybe_reap_usage(self) -> int | None:
        """Release stale usage reservations at most every `usage_reap_every` seconds (jobs with a live lease are kept)."""
        now = time.monotonic()
        if self._last_usage_reap is not None and now - self._last_usage_reap < self.usage_reap_every: return None
        self._last_usage_reap = now
        try: return self.svc.reap_usage()
        except Exception as e:
            obs.log(log, logging.ERROR, "usage reap crashed", error=str(e)); return None

    def run_once(self) -> bool:
        """In-process worker pass (local/dev worker only: execute_job refuses to run in prod without a sandbox
        factory). Prod jobs are claimed by the dispatcher Lambda and executed in CodeBuild (remediation.codebuild_job),
        which shares run_claimed below."""
        self.q.reap()
        self.maybe_reap_usage()
        job = self.q.claim(self.id, self.lease)
        if not job: return False
        self.run_claimed(job, self.id)
        return True

    def run_claimed(self, job: dict, owner: str, sandbox_factory=None) -> str:
        """Execute a job this process holds the lease on (as `owner`), heartbeating while it runs, then complete it,
        or fail it for a retry. Returns "done" (complete landed), "lease_lost" (complete found another holder) or the
        fail() result ("retry" / "dead" / None)."""
        tenant, jid = str(job["tenant_id"]), str(job["id"])
        obs.tenant_ctx.set(tenant)
        stop = threading.Event()
        def hb():
            while not stop.wait(self.lease / 3): self.q.heartbeat(tenant, jid, owner, self.lease)
        t = threading.Thread(target=hb, daemon=True); t.start()
        try:
            ev = self.svc.execute_job(job) if sandbox_factory is None else self.svc.execute_job(job, sandbox_factory=sandbox_factory)
            ok = self.q.complete(tenant, jid, owner, ev["outcome"], ev)
            obs.log(log, logging.INFO, "job finished", job=jid, outcome=ev["outcome"], lease_kept=ok)
            return "done" if ok else "lease_lost"
        except Exception as e:     # infrastructure failure => retry w/ backoff; domain failures are outcomes, not exceptions
            r = self.q.fail(tenant, jid, owner, f"{type(e).__name__}: {e}")
            obs.log(log, logging.ERROR, "job crashed", job=jid, action=r, error=str(e))
            # retries exhausted, or the result could not be stored (complete() dead-lettered the job after its
            # settle had already held the use for a human): the use goes back
            if r == "dead" or isinstance(e, OversizedResult):
                try: self.svc.release_usage(job, "dead")
                except Exception as e2: obs.log(log, logging.ERROR, "usage release failed", job=jid, error=str(e2))
            return r
        finally:
            stop.set()

    def _db(self):
        """The Postgres Database under the store (None on the item backends)."""
        return getattr(self.svc.storage, "db", None)

    def _sync_if_due(self, interval_hours: float, run=None) -> bool:
        last = self.svc.db_last_sync()
        if last is not None and (__import__("datetime").datetime.now(last.tzinfo) - last).total_seconds() < interval_hours * 3600: return False
        (run or self._default_sync)()
        return True

    def maybe_sync(self, interval_hours: float, run=None) -> bool:
        """Run the upstream sync at most once per interval across all workers (Postgres advisory lock). The item
        backends have no such lock: there the scheduled sync is a single-concurrency function (Task 48), and a worker
        that is configured to sync anyway only checks the last run."""
        db = self._db()
        if db is None: return self._sync_if_due(interval_hours, run)
        from sqlalchemy import text
        with db.engine.connect() as c:
            if not c.execute(text("SELECT pg_try_advisory_lock(727003)")).scalar(): return False
            try:
                return self._sync_if_due(interval_hours, run)
            finally:
                c.execute(text("SELECT pg_advisory_unlock(727003)")); c.commit()

    def _default_sync(self):
        import os
        from .sync.runner import run_sync
        from .secrets import provider_from_env
        run_sync(["all"], data_dir=os.environ.get("SYNC_DATA_DIR", "/work/sync"), kb=self.svc.kb_root, secrets=provider_from_env(), record=self.svc.record_sync_run)

    def next_delay(self, delay: float) -> float:
        """Idle backoff step: double up to `max_poll` (run_forever resets to `poll` after a job)."""
        return min(self.max_poll, delay * 2)

    def run_forever(self):
        interval = float(os.environ.get("SYNC_INTERVAL_HOURS", "0"))
        delay = self.poll
        while True:
            if interval:
                try: self.maybe_sync(interval)
                except Exception as e: obs.log(log, logging.ERROR, "scheduled sync crashed", error=str(e))
            if self.run_once():
                delay = self.poll
                continue
            if delay >= self.max_poll:
                # fully idle: drop pooled connections so the DB sees none between polls (Aurora can only auto-pause
                # with zero connections, and only if max_poll exceeds its pause delay and nothing else is connected)
                try:
                    db = self._db()
                    if db is not None: db.engine.dispose()
                except Exception as e: obs.log(log, logging.WARNING, "pool dispose failed", error=str(e))
            time.sleep(delay)
            delay = self.next_delay(delay)
