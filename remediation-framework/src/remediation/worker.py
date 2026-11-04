"""Worker loop: reap expired leases, claim with per-tenant cap, run, complete or fail-with-retry."""
from __future__ import annotations
import logging, socket, os, threading, time
from . import obs

log = logging.getLogger("remediation.worker")


class Worker:
    def __init__(self, service, worker_id=None, lease_seconds=300, poll=2.0):
        self.svc, self.q = service, service.q
        self.id = worker_id or f"{socket.gethostname()}-{os.getpid()}"
        self.lease, self.poll = lease_seconds, poll

    def run_once(self) -> bool:
        self.q.reap()
        job = self.q.claim(self.id, self.lease)
        if not job: return False
        tenant, jid = str(job["tenant_id"]), str(job["id"])
        obs.tenant_ctx.set(tenant)
        stop = threading.Event()
        def hb():
            while not stop.wait(self.lease / 3): self.q.heartbeat(tenant, jid, self.id, self.lease)
        t = threading.Thread(target=hb, daemon=True); t.start()
        try:
            ev = self.svc.execute_job(job)
            ok = self.q.complete(tenant, jid, self.id, ev["outcome"], ev)
            obs.log(log, logging.INFO, "job finished", job=jid, outcome=ev["outcome"], lease_kept=ok)
        except Exception as e:     # infrastructure failure => retry w/ backoff; domain failures are outcomes, not exceptions
            r = self.q.fail(tenant, jid, self.id, f"{type(e).__name__}: {e}")
            obs.log(log, logging.ERROR, "job crashed", job=jid, action=r, error=str(e))
        finally:
            stop.set()
        return True

    def run_forever(self):
        while True:
            if not self.run_once(): time.sleep(self.poll)
