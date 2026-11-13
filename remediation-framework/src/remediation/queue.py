"""Postgres job queue: idempotent enqueue, SKIP LOCKED claims, leases, exponential backoff retries, dead-letter.
The Postgres implementation of the JobQueue port only (wrapped by store.postgres.PgJobQueue); callers use
`store.bind(scope).jobs`. `backoff` / BACKOFF_BASE_S are shared with the item queue."""
from __future__ import annotations
import json
from sqlalchemy import text

BACKOFF_BASE_S = 5
BACKOFF_CAP_S = 600


def backoff(attempt: int, base: int = BACKOFF_BASE_S) -> int:
    return min(BACKOFF_CAP_S, base * (2 ** max(0, attempt - 1)))


class Queue:
    def __init__(self, db, backoff_base: int = BACKOFF_BASE_S):
        self.db, self.base = db, backoff_base

    def enqueue(self, tenant_id, project_id, idempotency_key, params=None, max_attempts=3, job_id=None, account_id=None):
        """Returns (job_id, created). Same (tenant, key) never creates a second job. `job_id` lets the caller pick the
        id up front (metering reserves against it before the job exists); `account_id` is the person it draws on."""
        with self.db.tenant(tenant_id) as c:
            row = c.execute(text("INSERT INTO jobs(id,tenant_id,project_id,idempotency_key,params,max_attempts,account_id) "
                                 "VALUES (coalesce(CAST(:i AS uuid), gen_random_uuid()),:t,:p,:k,CAST(:pa AS jsonb),:m,CAST(:a AS uuid)) "
                                 "ON CONFLICT (tenant_id,idempotency_key) DO NOTHING RETURNING id"),
                            {"i": str(job_id) if job_id else None, "t": str(tenant_id), "p": str(project_id), "k": idempotency_key,
                             "pa": json.dumps(params or {}), "m": max_attempts, "a": str(account_id) if account_id else None}).first()
            if row: return str(row[0]), True
            return str(c.execute(text("SELECT id FROM jobs WHERE idempotency_key=:k"), {"k": idempotency_key}).scalar()), False

    def find(self, tenant_id, idempotency_key):
        """The job id already enqueued under this key in this tenant, or None."""
        with self.db.tenant(tenant_id) as c:
            r = c.execute(text("SELECT id FROM jobs WHERE idempotency_key=:k"), {"k": idempotency_key}).scalar()
            return str(r) if r else None

    def live_ids(self) -> list[str]:
        """Ids of in-flight jobs: queued, or running with a live lease (all tenants; system scope)."""
        with self.db.system() as c:
            return [str(r[0]) for r in c.execute(text("SELECT live_job_ids()"))]

    def claim(self, worker_id: str, lease_seconds: int = 300):
        with self.db.system() as c:
            r = c.execute(text("SELECT * FROM claim_job(:w,:l)"), {"w": worker_id, "l": lease_seconds}).first()
            return dict(r._mapping) if r else None

    def heartbeat(self, tenant_id, job_id, worker_id, lease_seconds=300) -> bool:
        with self.db.tenant(tenant_id) as c:
            return c.execute(text("UPDATE jobs SET locked_until=now()+make_interval(secs=>:l) WHERE id=:i AND locked_by=:w AND status='running'"),
                             {"l": lease_seconds, "i": job_id, "w": worker_id}).rowcount == 1

    def complete(self, tenant_id, job_id, worker_id, outcome, result):
        with self.db.tenant(tenant_id) as c:
            n = c.execute(text("UPDATE jobs SET status='done', outcome=:o, result=CAST(:r AS jsonb), locked_by=NULL, locked_until=NULL, updated_at=now() "
                               "WHERE id=:i AND locked_by=:w AND status='running'"),
                          {"o": outcome, "r": json.dumps(result, default=str), "i": job_id, "w": worker_id}).rowcount
            return n == 1      # False => lease was lost; another worker owns it

    def fail(self, tenant_id, job_id, worker_id, error: str):
        """Infrastructure failure: retry with backoff, dead-letter when attempts are exhausted."""
        with self.db.tenant(tenant_id) as c:
            row = c.execute(text("SELECT attempts, max_attempts FROM jobs WHERE id=:i AND locked_by=:w AND status='running'"), {"i": job_id, "w": worker_id}).first()
            if not row: return None
            attempts, mx = row
            if attempts >= mx:
                c.execute(text("UPDATE jobs SET status='dead', error=:e, locked_by=NULL, locked_until=NULL, updated_at=now() WHERE id=:i"), {"e": error[:2000], "i": job_id})
                return "dead"
            c.execute(text("UPDATE jobs SET status='queued', error=:e, run_after=now()+make_interval(secs=>:b), locked_by=NULL, locked_until=NULL, updated_at=now() WHERE id=:i"),
                      {"e": error[:2000], "b": backoff(attempts, self.base), "i": job_id})
            return "retry"

    def reap(self) -> int:
        with self.db.system() as c:
            return c.execute(text("SELECT reap_expired_jobs()")).scalar()

    def get(self, tenant_id, job_id):
        with self.db.tenant(tenant_id) as c:
            r = c.execute(text("SELECT * FROM jobs WHERE id=:i"), {"i": job_id}).first()
            return dict(r._mapping) if r else None

    def list(self, tenant_id, limit=100):
        with self.db.tenant(tenant_id) as c:
            return [dict(r._mapping) for r in c.execute(text("SELECT j.*, p.name AS project_name FROM jobs j JOIN projects p ON p.id=j.project_id ORDER BY j.created_at DESC LIMIT :l"), {"l": limit})]

    def event(self, tenant_id, job_id, stage, message):
        with self.db.tenant(tenant_id) as c:
            c.execute(text("INSERT INTO job_events(tenant_id,job_id,stage,message) VALUES (:t,:j,:s,:m)"), {"t": str(tenant_id), "j": job_id, "s": stage, "m": message[:1000]})

    def events(self, tenant_id, job_id):
        with self.db.tenant(tenant_id) as c:
            return [dict(r._mapping) for r in c.execute(text("SELECT stage,message,ts FROM job_events WHERE job_id=:j ORDER BY id"), {"j": job_id})]
