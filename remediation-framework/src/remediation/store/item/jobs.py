"""JobQueue on the ItemStore (spec 2.2): leases by conditional writes, no SKIP LOCKED, no advisory lock.

Items (main table, keys from store/keys.py; every timestamp is an iso() string, so string order is time order):
  T#t/JOB#j        job: job_id, tenant_id, project_id, project_name, idempotency_key, status queued|running|done|dead,
                   outcome, attempts, max_attempts, run_after, lease_owner, lease_until, error, params (JSON text),
                   result_summary (JSON text), result_ref, account_id, email_key, identity_key, created_at,
                   updated_at. Sparse indexes: GSI1 `Q#<shard>` / `<run_after>#j` while queued (claim discovery),
                   GSI2 `T#t#JOBS` / `<created_at>#j` (listing), GSI3 `LEASE#<shard>` / `<lease_until>#j` while
                   running (lease reaper, live_ids).
  T#t/IDEMP#<key>  job_id: one job per tenant and idempotency key (replaces UNIQUE (tenant_id, idempotency_key)).
  T#t#JOB#j/EV#<ts>#<seq>   job event (stage, message[:1000]); TTL 180 days.
  T#t/META         running (jobs holding a slot), max_concurrency, owner_count (0 = frozen).

Every index is eventually consistent and only a hint: claim and the reaper re-read the job item strongly and act
through ONE transaction conditioned on what they read (status, run_after, attempts, lease owner and lease_until), so a
stale index row can never claim a job twice, claim it early or reap a renewed lease. Every transition into or out of
`running` moves the tenant's `running` counter in the same transaction; claims carry `running < max_concurrency`, so
the cap holds without a lock. `reconcile_running` compares the counter with the running jobs.

Enqueue is ONE transaction: idempotency sentinel, job, tenant-meta ConditionCheck (not frozen), project
ConditionCheck (the job's project is this tenant's) and, for a person, the ledger's reserve actions with the job's
tenant (Ruling 25: the reaper's job check needs it). The job keeps the person's allowance keys as they were at
enqueue (`email_key`, `identity_key`, Ruling 23): settles pass `email_key` to the ledger, so they never depend on the
live profile (a deleted account's job still settles).

`lease_until` is written with iso() and only ever compared as a string, here and in the ledger reaper's
`job_not_live` ConditionCheck (Ruling 25).

Retries: a cancelled transaction is re-read and decided again (jittered, `retry_budget` attempts, then Busy; claim
gives up on that job and moves on). Tokens are uuid5 of job, operation (with the worker and the attempts read, so two
workers never share one) and attempt number.
"""
from __future__ import annotations

import datetime as dt
import itertools
import json
import time
import uuid
from collections.abc import Callable

from remediation import obs
from remediation.accounts.store import Forbidden
from remediation.metering.ledger import QuotaExhausted
from remediation.queue import BACKOFF_BASE_S, backoff
from remediation.store import keys
from remediation.store.blobs import evidence_key
from remediation.store.errors import (
    Busy,
    ConditionFailed,
    IdempotentParameterMismatch,
    StoreError,
    TransactionConflict,
)
from remediation.store.item.accounts import _epoch, iso
from remediation.store.item.ledger import RETRY_BUDGET, full_jitter, tx_token
from remediation.store.items import (
    Add,
    And,
    Check,
    Eq,
    Exists,
    Gt,
    ItemStore,
    Le,
    Lt,
    NotExists,
    Or,
    Put,
    Remove,
    Set,
    Update,
)
from remediation.store.scopes import Scope, check_queue_call, require_person

UTC = dt.timezone.utc
QUEUE_SHARDS = 8
EVENT_TTL = dt.timedelta(days=180)
MAX_ERROR = 2000
MAX_MESSAGE = 1000
# The largest JSON result kept whole on the job item (DynamoDB items are at most 400 KB, the rest of the job is small);
# a larger one goes to the blob store (Task 34) and the item keeps `result_ref` and a stub.
MAX_RESULT_BYTES = 300_000
LEASE_EXPIRED = " [lease expired]"
DEFAULT_MAX_CONCURRENCY = 2
_event_seq = itertools.count()
_LEASE_FIELDS = [Remove("lease_owner"), Remove("lease_until"), Remove("GSI3PK"), Remove("GSI3SK")]


class OversizedResult(StoreError):
    """complete() got a result too large for the job item (and no blob store to put it in). The job was moved to the
    terminal `dead` state in the same call, so it is never claimed or retried again (a retry would re-run the job and
    could open a second PR); a later fail() of it is a no-op."""

    def __init__(self, job_id: str, size: int):
        super().__init__(f"job {job_id}: result of {size} bytes exceeds {MAX_RESULT_BYTES}; job dead-lettered")
        self.job_id, self.size = job_id, size


class JobIdInUse(StoreError):
    """enqueue() was given a job_id that already names another job of the tenant (under another idempotency key)."""


def retrying(attempt: Callable[[int], object], budget: int = RETRY_BUDGET,
             jitter: Callable[[int], float] = full_jitter) -> object:
    """Run `attempt(n)` (read, decide, one conditional transaction) until it does not lose a race; jittered backoff
    between attempts, Busy after `budget`."""
    for n in range(budget):
        try:
            return attempt(n)
        except (TransactionConflict, IdempotentParameterMismatch):
            time.sleep(jitter(n))
    raise Busy(1)


def _parse(ts: str | None) -> dt.datetime | None:
    return None if ts is None else dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def _failed(e: TransactionConflict, i: int) -> bool:
    """Did action `i` of the cancelled transaction fail its condition?"""
    return len(e.reasons) > i and e.reasons[i] == "ConditionalCheckFailed"


def _due(now: dt.datetime) -> str:
    """Upper bound (exclusive) for `<ts>#<job>` index keys with ts <= now: `$` sorts right after `#`."""
    return f"{iso(now)}$"


def _queued_index(job_id: str, run_after: str) -> list:
    return [Set("GSI1PK", f"Q#{keys.shard(job_id, QUEUE_SHARDS)}"), Set("GSI1SK", f"{run_after}#{job_id}")]


def _job_out(i: dict) -> dict:
    """The job in Queue's row shape (legacy names: `id`, `locked_by`, `locked_until`, `result`), plus the allowance
    keys and blob reference the item backend keeps."""
    return {
        "id": i["job_id"], "tenant_id": i["tenant_id"], "project_id": i["project_id"],
        "project_name": i.get("project_name"), "idempotency_key": i["idempotency_key"], "status": i["status"],
        "outcome": i.get("outcome"), "attempts": int(i["attempts"]), "max_attempts": int(i["max_attempts"]),
        "run_after": _parse(i["run_after"]), "locked_by": i.get("lease_owner"),
        "locked_until": _parse(i.get("lease_until")), "params": json.loads(i.get("params") or "{}"),
        "result": json.loads(i["result_summary"]) if "result_summary" in i else None,
        "result_ref": i.get("result_ref"), "error": i.get("error"), "created_at": _parse(i["created_at"]),
        "updated_at": _parse(i["updated_at"]), "account_id": i.get("account_id"), "email_key": i.get("email_key"),
        "identity_key": i.get("identity_key"),
    }


class ItemJobQueue:
    """`ledger` is the ItemLedger bound to the same scope (enqueue reserves through it); `blobs` (a BlobStore,
    optional) takes results over MAX_RESULT_BYTES on complete, and get() reads them back."""

    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None, blobs=None,
                 *, ledger=None, backoff_base: int = BACKOFF_BASE_S, retry_budget: int = RETRY_BUDGET,
                 jitter: Callable[[int], float] = full_jitter):
        self.items, self.scope, self.blobs = items, scope, blobs
        self.clock = clock or (lambda: dt.datetime.now(UTC))
        self._ledger, self.base = ledger, backoff_base
        self.retry_budget, self.jitter = retry_budget, jitter

    # ---- helpers ---------------------------------------------------------------------------------------------------
    def _retrying(self, attempt: Callable[[int], object]) -> object:
        return retrying(attempt, self.retry_budget, self.jitter)

    def _pages(self, pk: str, index: str | None = None, **kw):
        start = None
        while True:
            page = self.items.query("main", pk, index=index, start=start, **kw)
            yield from page.items
            if page.next is None:
                return
            start = page.next

    @staticmethod
    def _release_slot(t: str) -> Update:
        """running - 1, unconditioned: a transition out of `running` is never blocked by the counter (drift is what
        reconcile_running reports)."""
        return Update(keys.tenant_meta_key(t), [Add("running", -1)])

    # ---- enqueue ---------------------------------------------------------------------------------------------------
    def enqueue(self, tenant_id, project_id, idempotency_key, params=None, max_attempts=3, job_id=None, account_id=None):
        """Returns (job_id, created); the same (tenant, key) never creates a second job or a second reservation.
        With `account_id` (which must be the scope's person, or the scope is system) the person's use is reserved in
        the same transaction: QuotaExhausted / JobAlreadySettled leave nothing written. A frozen organisation is
        refused (Forbidden); a project the tenant does not have raises LookupError."""
        t, p, aid = str(tenant_id), str(project_id), None if account_id is None else str(account_id)
        jid = str(job_id) if job_id else str(uuid.uuid4())
        check_queue_call(self.scope, "enqueue", t, p, jid, *([aid] if aid is not None else []))
        if aid is not None:
            require_person(self.scope, aid, system=True)
            if self._ledger is None:
                raise ValueError("a metered enqueue needs the ledger")
        if not isinstance(idempotency_key, str) or not idempotency_key:
            raise ValueError("idempotency_key must be a non-empty string")
        sentinel = keys.job_idempotency_key(t, idempotency_key)
        params_text = json.dumps(params or {}, default=str)
        reserved = [False]  # did the landed transaction make a new reservation (not one already held: a transfer's)?

        def attempt(n: int) -> tuple[str, bool]:
            existing = self.items.get(sentinel)
            if existing is not None:
                return existing["job_id"], False
            meta, project = self.items.transact_get([keys.tenant_meta_key(t), keys.project_key(t, p)])
            if meta is None or int(meta.get("owner_count", 0)) <= 0:
                raise Forbidden("organisation is frozen")
            if project is None:
                raise LookupError("project not found")
            now = iso(self.clock())
            job = {"type": "job", "job_id": jid, "tenant_id": t, "project_id": p,
                   "project_name": project.get("name"), "idempotency_key": idempotency_key, "status": "queued",
                   "attempts": 0, "max_attempts": int(max_attempts), "run_after": now, "params": params_text,
                   "created_at": now, "updated_at": now, "GSI2PK": f"T#{t}#JOBS", "GSI2SK": f"{now}#{jid}",
                   **{op.attr: op.value for op in _queued_index(jid, now)}}
            reserve = []
            if aid is not None:
                ek, ik = self._ledger.keys_for(aid)
                job.update(account_id=aid, email_key=ek, identity_key=ik)
                reserve = self._ledger.reserve_ops(aid, jid, _parse(now), tenant_id=t)
            reserved[0] = any(isinstance(op, Put) for op in reserve)
            ops = [Put(sentinel, {"type": "job_idempotency", "job_id": jid}, NotExists("PK")),
                   Put(keys.job_key(t, jid), job, NotExists("PK")),
                   Check(keys.tenant_meta_key(t), Gt("owner_count", 0)),
                   Check(keys.project_key(t, p), Exists("PK")),
                   *reserve]
            try:
                self.items.transact(ops, tx_token(jid, "enqueue", n))
            except TransactionConflict as e:
                if _failed(e, 2):
                    raise Forbidden("organisation is frozen") from None
                if _failed(e, 3):
                    raise LookupError("project not found") from None
                if _failed(e, 1) and not _failed(e, 0):  # not a racing enqueue of this key: the id names another job
                    raise JobIdInUse(f"job id {jid} is already in use") from None
                raise  # the key was taken meanwhile, or a counter moved: re-read and decide again
            return jid, True

        try:
            out = self._retrying(attempt)
        except QuotaExhausted:
            obs.USAGE_RESERVATIONS.labels("exhausted").inc()
            raise
        if out[1] and reserved[0]:  # the same metric the ledger's own reserve counts (reserve_ops does not)
            obs.USAGE_RESERVATIONS.labels("ok").inc()
        return out

    def find(self, tenant_id, idempotency_key):
        t = str(tenant_id)
        check_queue_call(self.scope, "find", t)
        if not isinstance(idempotency_key, str) or not idempotency_key:
            return None
        s = self.items.get(keys.job_idempotency_key(t, idempotency_key))
        return s["job_id"] if s else None

    # ---- claim -----------------------------------------------------------------------------------------------------
    def claim(self, worker_id: str, lease_seconds: int = 300):
        """Claim the due queued job that has waited longest, across tenants, within each tenant's max_concurrency
        (system scope). Discovery reads the queue index; each candidate is re-read and claimed by its own
        conditional transaction, losers move on."""
        check_queue_call(self.scope, "claim")
        now = self.clock()
        # Reads the whole due backlog of all 8 shards per call: fine at today's queue sizes. Flag for the Task 47
        # dispatcher tuning (page per shard and merge lazily, or let the stream dispatcher claim_specific instead).
        rows = [r for s in range(QUEUE_SHARDS) for r in self._pages(f"Q#{s}", index="GSI1", sk_lt=_due(now))]
        full: set[str] = set()
        for row in sorted(rows, key=lambda r: r["GSI1SK"]):
            if row.get("tenant_id") in full or not row.get("job_id"):
                continue
            got = self._claim_one(row["tenant_id"], row["job_id"], str(worker_id), lease_seconds, now, full)
            if got is not None:
                return got
        return None

    def claim_specific(self, tenant_id, job_id, owner, lease_seconds=300) -> dict | None:
        """Claim this job if it is queued and due and its tenant has a free slot (the dispatcher's claim)."""
        t, j = str(tenant_id), str(job_id)
        check_queue_call(self.scope, "claim_specific", t, j)
        return self._claim_one(t, j, str(owner), lease_seconds, self.clock(), set())

    def _claim_one(self, t: str, j: str, worker: str, lease_seconds: int, now: dt.datetime, full: set) -> dict | None:
        def attempt(n: int) -> dict | None:
            job = self.items.get(keys.job_key(t, j))
            # the run_after test is a cost guard (the Tx condition below is the correctness guard): without it a
            # not-yet-due job would burn the whole retry budget on transactions doomed to cancel
            if job is None or job["status"] != "queued" or job["run_after"] > iso(now):
                return None
            meta = self.items.get(keys.tenant_meta_key(t))
            if meta is None:
                return None
            cap = int(meta.get("max_concurrency", DEFAULT_MAX_CONCURRENCY))
            if int(meta.get("running", 0)) >= cap:
                full.add(t)
                return None
            lease_until = iso(now + dt.timedelta(seconds=int(lease_seconds)))
            attempts = job["attempts"]
            shard = keys.shard(j, QUEUE_SHARDS)
            job_ops = [Set("status", "running"), Add("attempts", 1), Set("lease_owner", worker),
                       Set("lease_until", lease_until), Set("updated_at", iso(now)), Remove("GSI1PK"),
                       Remove("GSI1SK"), Set("GSI3PK", f"LEASE#{shard}"), Set("GSI3SK", f"{lease_until}#{j}")]
            job_cond = And(Eq("status", "queued"), Le("run_after", iso(now)), Eq("attempts", attempts))
            cap_cond = And(Or(NotExists("running"), Lt("running", cap)),
                           Eq("max_concurrency", meta["max_concurrency"]) if "max_concurrency" in meta
                           else NotExists("max_concurrency"))
            self.items.transact([Update(keys.job_key(t, j), job_ops, job_cond),
                                 Update(keys.tenant_meta_key(t), [Add("running", 1)], cap_cond)],
                                tx_token(j, f"claim:{worker}:{attempts}", n))
            job.update(status="running", attempts=attempts + 1, lease_owner=worker, lease_until=lease_until,
                       updated_at=iso(now))
            return _job_out(job)

        try:
            return self._retrying(attempt)
        except Busy:
            return None  # contended: another claimer is working on it; move on

    # ---- lease holder ----------------------------------------------------------------------------------------------
    def heartbeat(self, tenant_id, job_id, worker_id, lease_seconds=300) -> bool:
        """Extend the lease; False when this worker no longer holds it (same contract as today)."""
        t, j = str(tenant_id), str(job_id)
        check_queue_call(self.scope, "heartbeat", t, j)
        now = self.clock()
        lease_until = iso(now + dt.timedelta(seconds=int(lease_seconds)))
        try:
            self.items.write(Update(keys.job_key(t, j),
                                    [Set("lease_until", lease_until), Set("GSI3SK", f"{lease_until}#{j}"),
                                     Set("updated_at", iso(now))],
                                    And(Eq("status", "running"), Eq("lease_owner", str(worker_id)))))
        except ConditionFailed:
            return False
        return True

    def _held(self, t: str, j: str, worker: str) -> dict | None:
        job = self.items.get(keys.job_key(t, j))
        if job is None or job["status"] != "running" or job.get("lease_owner") != worker:
            return None
        return job

    @staticmethod
    def _holder_cond(job: dict, worker: str) -> And:
        return And(Eq("status", "running"), Eq("lease_owner", worker), Eq("attempts", job["attempts"]))

    def complete(self, tenant_id, job_id, worker_id, outcome, result):
        """running -> done by the lease holder; False when the lease was lost (another worker owns the job).
        A result of at most MAX_RESULT_BYTES (JSON) is kept whole on the item. A larger one goes to the blob store at
        evidence_key(t, j, attempts), one object per attempt (only after checking this worker still holds the job, so a stale worker does not overwrite
        the holder's blob); the item keeps `result_ref` and a stub `{outcome, result_truncated, result_bytes}`. With
        no blob store, or when the blob write raises, it cannot be kept: the job goes to the terminal `dead` state
        instead (never re-claimed or retried, as a re-run could open a second PR) and OversizedResult is raised."""
        t, j, w = str(tenant_id), str(job_id), str(worker_id)
        check_queue_call(self.scope, "complete", t, j)
        data = json.dumps(result, default=str).encode("utf-8")
        size = len(data)
        summary, ref, blob_error = data.decode("utf-8"), None, ""
        if size > MAX_RESULT_BYTES:
            summary = json.dumps({"outcome": outcome, "result_truncated": True, "result_bytes": size})
            if self.blobs is not None:
                held = self._held(t, j, w)
                if held is None:
                    return False
                try:  # per-attempt key: a stale worker of another attempt writes a different object
                    ref = self.blobs.put(evidence_key(t, j, int(held["attempts"])), data, tenant_id=t)
                except Exception as e:  # any failure: dead-letter below rather than leave the job to be retried
                    blob_error = f"; blob write failed: {type(e).__name__}"
        terminal = size > MAX_RESULT_BYTES and ref is None

        def attempt(n: int) -> bool:
            job = self._held(t, j, w)
            if job is None:
                return False
            ops = [Set("status", "dead" if terminal else "done"), Set("outcome", outcome),
                   Set("result_summary", summary), Set("updated_at", iso(self.clock())), *_LEASE_FIELDS]
            if terminal:
                ops.append(Set("error", f"result too large to store ({size} bytes){blob_error}"))
            if ref is not None:
                ops.append(Set("result_ref", ref))
            self.items.transact([Update(keys.job_key(t, j), ops, self._holder_cond(job, w)), self._release_slot(t)],
                                tx_token(j, f"complete:{w}:{job['attempts']}", n))
            return True

        landed = self._retrying(attempt)
        if terminal and landed:
            raise OversizedResult(j, size)
        return landed

    def fail(self, tenant_id, job_id, worker_id, error: str):
        """Infrastructure failure: back to queued after backoff(attempts), or dead when attempts are used up.
        Returns "retry" / "dead", or None when this worker does not hold the job. The use is NOT released here: the
        worker releases it on "dead" (today's order), passing the job's email_key."""
        t, j, w = str(tenant_id), str(job_id), str(worker_id)
        check_queue_call(self.scope, "fail", t, j)

        def attempt(n: int):
            job = self._held(t, j, w)
            if job is None:
                return None
            now = self.clock()
            attempts, mx = int(job["attempts"]), int(job["max_attempts"])
            ops = [Set("error", str(error)[:MAX_ERROR]), Set("updated_at", iso(now)), *_LEASE_FIELDS]
            if attempts >= mx:
                ops.append(Set("status", "dead"))
                result = "dead"
            else:
                run_after = iso(now + dt.timedelta(seconds=backoff(attempts, self.base)))
                ops += [Set("status", "queued"), Set("run_after", run_after), *_queued_index(j, run_after)]
                result = "retry"
            self.items.transact([Update(keys.job_key(t, j), ops, self._holder_cond(job, w)), self._release_slot(t)],
                                tx_token(j, f"fail:{w}:{attempts}", n))
            return result

        return self._retrying(attempt)

    # ---- lease reaper ----------------------------------------------------------------------------------------------
    def reap(self) -> int:
        """Requeue (or dead-letter, when attempts are used up) every running job whose lease ran out, appending
        ` [lease expired]` to its error (system scope). Returns how many this run moved."""
        check_queue_call(self.scope, "reap")
        now = self.clock()
        run, moved = uuid.uuid4().hex, 0
        for s in range(QUEUE_SHARDS):
            for row in self._pages(f"LEASE#{s}", index="GSI3", sk_lt=f"{iso(now)}#"):
                if row.get("tenant_id") and row.get("job_id"):
                    moved += self._reap_one(row["tenant_id"], row["job_id"], now, run)
        return moved

    def _reap_one(self, t: str, j: str, now: dt.datetime, run: str) -> int:
        def attempt(n: int) -> int:
            job = self.items.get(keys.job_key(t, j))
            if job is None or job["status"] != "running" or not job.get("lease_until", "") < iso(now):
                return 0
            ops = [Set("error", (job.get("error") or "") + LEASE_EXPIRED), Set("updated_at", iso(now)),
                   *_LEASE_FIELDS]
            if int(job["attempts"]) >= int(job["max_attempts"]):
                ops.append(Set("status", "dead"))
            else:
                ops += [Set("status", "queued"), *_queued_index(j, job["run_after"])]
            cond = And(Eq("status", "running"), Eq("lease_until", job["lease_until"]),
                       Eq("lease_owner", job.get("lease_owner")), Eq("attempts", job["attempts"]))
            # one token per run: a concurrent reaper's identical Tx must not be acknowledged to this run as its own
            self.items.transact([Update(keys.job_key(t, j), ops, cond), self._release_slot(t)],
                                tx_token(j, f"reap:{run}", n))
            return 1

        try:
            return int(self._retrying(attempt))
        except Busy:
            return 0  # contended (a heartbeat or complete keeps landing): left for the next run

    def live_ids(self) -> list[str]:
        """Ids of in-flight jobs (queued, or running on a lease still live), all tenants (system scope). Read from the
        indexes, so eventually consistent: the ledger reaper checks the job item itself and does not need this."""
        check_queue_call(self.scope, "live_ids")
        now = iso(self.clock())
        out = []
        for s in range(QUEUE_SHARDS):
            out += [r["job_id"] for r in self._pages(f"Q#{s}", index="GSI1") if r.get("status") == "queued"]
            out += [r["job_id"] for r in self._pages(f"LEASE#{s}", index="GSI3")
                    if r.get("status") == "running" and r.get("lease_until", "") > now]
        return out

    def reconcile_running(self, tenant_id) -> tuple[int, int]:
        """(stored running counter, running jobs counted from the job items) for one tenant; differ only by a bug."""
        t = str(tenant_id)
        check_queue_call(self.scope, "reconcile_running", t)
        meta = self.items.get(keys.tenant_meta_key(t)) or {}
        actual = sum(1 for i in self._pages(keys.tenant_partition(t), sk_prefix="JOB#") if i.get("status") == "running")
        return int(meta.get("running", 0)), actual

    # ---- reads and events ------------------------------------------------------------------------------------------
    def get(self, tenant_id, job_id):
        t, j = str(tenant_id), str(job_id)
        check_queue_call(self.scope, "get", t, j)
        item = self.items.get(keys.job_key(t, j))
        if item is None:
            return None
        out = _job_out(item)
        if out["result_ref"] and self.blobs is not None:  # the full result (list() keeps the stub: no blob reads)
            out["result"] = json.loads(self.blobs.get(out["result_ref"], tenant_id=t))
        return out

    def list(self, tenant_id, limit=100):
        """Newest first, through the tenant's GSI2 listing (eventually consistent: a job enqueued a moment ago may be
        missing)."""
        t = str(tenant_id)
        check_queue_call(self.scope, "list", t)
        out = []
        for row in self._pages(f"T#{t}#JOBS", index="GSI2", forward=False, limit=int(limit)):
            out.append(_job_out(row))
            if len(out) >= int(limit):
                break
        return out

    def event(self, tenant_id, job_id, stage, message):
        t, j = str(tenant_id), str(job_id)
        check_queue_call(self.scope, "event", t, j)
        now = self.clock()
        # fixed width: SK order is emission order within one timestamp and process; the random suffix keeps two
        # processes that emit for one job at the same instant with the same counter value from colliding
        seq = f"{next(_event_seq):012d}-{uuid.uuid4().hex[:12]}"
        self.items.write(Put(keys.job_event_key(t, j, iso(now), seq),
                             {"type": "job_event", "stage": stage, "message": str(message)[:MAX_MESSAGE],
                              "ts": iso(now), "ttl": _epoch(now + EVENT_TTL)}, NotExists("PK")))

    def events(self, tenant_id, job_id):
        t, j = str(tenant_id), str(job_id)
        check_queue_call(self.scope, "events", t, j)
        return [{"stage": e["stage"], "message": e["message"], "ts": _parse(e["ts"])}
                for e in self._pages(f"T#{t}#JOB#{j}", sk_prefix="EV#")]
