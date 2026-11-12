"""UsageLedger on the ItemStore (spec 2.1): one PR = one use, the plan's included uses (Hatchling: 3) per person per UTC
calendar month, counted over every account sharing the person's email key OR identity key.

Items (ledger table, keys from store/keys.py):
  U#E#ek/P#<yyyy-mm>, U#I#ik/P#<yyyy-mm>, U#P#ek#ik/P#<yyyy-mm>   counters: consumed, reserved, granted, v
  U#E#ek/R#<job>     reservation: state RESERVED|CONSUMED|RELEASED, period (fixed at reserve), ek, ik, account_id,
                     job_id, overage, awaiting_approval, created_at, reap_after, settled_at, reason; while RESERVED
                     also GSI1 `REAP#<shard(job)>` / `<reap_after>#<job>` (the reaper's index, Task 31)
  U#E#ek/EV#<ts>#<kind>#<job or request>   append-only usage event (never updated)
  U#E#ek/REQ#<id>    "request more uses": status pending|granted|declined, message, account_id, ek, ik, created_at,
                     decided_by, granted_qty; GSI1 `REQS#<status>` / `<created_at>#<id>` (the admin list)
  U#E#ek/REQPENDING, U#I#ik/REQPENDING   at most one pending request per person (either key)
  REQID#<id>/REQID   request id -> ek (grant / decline read the request strongly consistently)
and reads billing `A#a/PLAN` (plan_code, v; absent = hatchling), `PLAN#<code>/PLAN` (included_uses, overage_mode) and
`A#a/SUB` (plan_code, status), and on the reaper path the job item `T#t/JOB#j` (status, lease_until).

Counting is exact: the Postgres tally "events whose email_key = ek OR identity_key = ik" equals
C(E) + C(I) - C(P) (inclusion-exclusion), because every transition updates the three counters of its own keys.
Reserve is optimistic: a strongly consistent `transact_get` of the reservation, the three counters and the account
plan, then ONE transaction that Puts the reservation (`attribute_not_exists`), bumps each counter with condition
`v = <read v>` (or no `v` yet), ConditionChecks the account plan version and Puts the usage event. Any concurrent
change to those items cancels it; the ledger re-reads and retries with jitter, `retry_budget` attempts in all, then
raises Busy (never QuotaExhausted by mistake, never a fourth use). This serialises everyone touching a counter item,
which is what the Postgres per-person lock on both keys did.

Consume, release and transfer settle the reservation with condition `state = RESERVED` (one of two racing settles
wins) and update the counters of the reservation's STORED keys and period (keys may have changed since; the period is
the reserve's, so a December reserve consumed in January is a December use). Counters still get `v + 1` so concurrent
reserves re-read. The settles (consume, release, mark_awaiting, is_overage) take the `email_key` the job item stored at
enqueue (Ruling 23) and then address the reservation by it alone: a job settles even after its account was deleted
(whose profile, and so keys_for, is gone). Without it they fall back to keys_for (LookupError for a deleted account). Transaction tokens are `uuid5(NAMESPACE_URL, "<job>:<op>:<attempt>")`: they make an SDK retry of
one attempt idempotent; logical idempotency comes from the item-state conditions (a reserve retried after a lost
response finds its reservation and returns). A token reused with other parameters is re-read like a conflict.

The guards of the SQL definer functions are Python checks here: scope (store.scopes.check_ledger_call) and "reserve,
reap and grant time not more than 5 minutes ahead of the clock".

Metered overage (migration 0008, Ruling 19): past the allowance a reserve still lands, flagged `overage`, when the
person's plan is `metered` and their subscription is active/trialing on that same plan; the Tx then ConditionChecks the
subscription (`status IN (active, trialing) AND plan_code`). The plan item's `included_uses` / `overage_mode` are
ConditionChecked at their read values too, so a reseed racing a reserve cancels it.

Reaper (system scope): discovery through GSI1 `REAP#<shard>` (eventually consistent, so only a hint), then per
reservation a strongly consistent re-read and ONE Tx releasing it (reason `reaped`) conditioned on `state = RESERVED`,
the `awaiting_approval` flag it decided on and, when the reservation names its tenant, a ConditionCheck that the job
is not live (`NOT status = queued AND NOT (status = running AND lease_until > :now)`). A stale index row is harmless;
a reserve not yet indexed is reaped on a later run. `keep` (the legacy live-job list) is honoured as well.

Requests and grants (system scope for grant / decline / list): request_more puts the request, its id pointer and both
pending sentinels (`attribute_not_exists`); grant / decline flip `status = pending` and delete the sentinels, and a
grant adds `granted += qty` to the request's own keys in the period of the admin's `now`, with a `grant` event. Each
is audited (usage.request / usage.grant / usage.decline) after it commits.
"""
from __future__ import annotations

import datetime as dt
import logging
import random
import time
import uuid
from collections.abc import Callable

from remediation import obs
from remediation.accounts.identity import identity_key_hash
from remediation.metering.ledger import JobAlreadySettled, QuotaExhausted, UsageStatus
from remediation.store import keys
from remediation.store.errors import (
    Busy,
    ConditionFailed,
    IdempotentParameterMismatch,
    StoreError,
    TransactionConflict,
)
from remediation.accounts.store import _actor
from remediation.metering.ledger import NoPendingRequest, RequestPending
from remediation.store.item.accounts import iso
from remediation.store.items import (
    Add,
    And,
    Check,
    Delete,
    Eq,
    Exists,
    Gt,
    In,
    ItemKey,
    ItemStore,
    Not,
    NotExists,
    Or,
    Put,
    Remove,
    Set,
    Update,
)
from remediation.store.scopes import Scope, check_ledger_call

LOG = logging.getLogger("remediation.metering")
UTC = dt.timezone.utc
RETRY_BUDGET = 25
MAX_AGE = dt.timedelta(minutes=40)  # a held use with no live job is reaped after this
HOLD_AGE = dt.timedelta(days=7)  # ... or after this while a verified fix awaits approval (Ruling 4)
FUTURE_SKEW = dt.timedelta(minutes=5)  # usage_assert_not_future
DEFAULT_PLAN = "hatchling"  # no account-plan item means Hatchling
RESERVED, CONSUMED, RELEASED = "RESERVED", "CONSUMED", "RELEASED"
PAYING = ("active", "trialing")  # subscription states that may run past the allowance (usage_overage_allowed)
REAP_SHARDS = 8
REQUEST_STATUSES = ("pending", "granted", "declined")
MAX_REQUEST_MESSAGE = 2000
_rng = random.SystemRandom()


class NoReservation(LookupError):
    """consume() of a job this person holds no reservation for (the SQL function's 'no reservation for job')."""


def tx_token(job_id: str, op: str, attempt: int) -> str:
    """ClientRequestToken of one attempt of one ledger operation (36 characters)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{job_id}:{op}:{attempt}"))


def full_jitter(attempt: int) -> float:
    """Seconds to wait after losing attempt `attempt` (0-based): uniform in [0, min(50 ms, 2 ms * 2**attempt)]."""
    return _rng.uniform(0, min(0.05, 0.002 * 2**attempt))


def period_start(period: str) -> dt.datetime:
    return dt.datetime.strptime(period, "%Y-%m").replace(tzinfo=UTC)


def resets_at(period: str) -> dt.datetime:
    """Start of the month after `period` (yyyy-mm), UTC."""
    start = period_start(period)
    return (start.replace(day=28) + dt.timedelta(days=4)).replace(day=1)


def _parse(ts: str) -> dt.datetime:
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def _opt(v) -> str | None:
    return None if v is None else str(v)


def _given(*vals) -> tuple:
    """The optional ids that were passed (for the `#` / empty checks of check_ledger_call)."""
    return tuple(v for v in vals if v is not None)


def _n(item: dict | None, field: str) -> int:
    return int(item.get(field, 0)) if item else 0


def _union(counters: list[dict | None], field: str) -> int:
    """C(E) + C(I) - C(P) for one counter field."""
    e, i, p = (_n(c, field) for c in counters)
    return e + i - p


def job_not_live(now: dt.datetime) -> And:
    """The reaper's job ConditionCheck (replaces `p_keep = live_job_ids()`): the job is neither queued nor running on
    a lease that is still live at `now`. A missing job item passes. `lease_until` is the iso() string the queue
    writes."""
    return And(Not(Eq("status", "queued")), Not(And(Eq("status", "running"), Gt("lease_until", iso(now)))))


def _job_live(job: dict | None, now: dt.datetime) -> bool:
    """job_not_live, evaluated in Python on a strongly consistent read (to skip without a doomed transaction)."""
    if job is None:
        return False
    lease = job.get("lease_until")
    return job.get("status") == "queued" or (job.get("status") == "running" and isinstance(lease, str)
                                              and lease > iso(now))


class ItemLedger:
    def __init__(self, items: ItemStore, scope: Scope, salt: bytes, clock: Callable[[], dt.datetime] | None = None,
                 retry_budget: int = RETRY_BUDGET, jitter: Callable[[int], float] = full_jitter, *,
                 audit: Callable | None = None):
        if retry_budget < 1:
            raise ValueError("retry_budget must be at least 1")
        self.items, self.scope, self.salt = items, scope, salt
        self.clock = clock or (lambda: dt.datetime.now(UTC))
        self.retry_budget, self.jitter = retry_budget, jitter
        self._audit = audit or (lambda *a, **k: None)

    # ---- keys ------------------------------------------------------------------------------------------------------
    def keys_for(self, account_id) -> tuple[str, str]:
        """(email_key, identity_key) for this account: the only place keys are computed (as Ledger.keys_for). The
        identity is the first `A#a/IDENT#` item in SK (byte) order; an account without one gets a per-account key."""
        check_ledger_call(self.scope, "keys_for", str(account_id))
        return self._keys(str(account_id))

    def _keys(self, aid: str) -> tuple[str, str]:
        profile = self.items.get(keys.account_profile_key(aid))
        if profile is None or "deleted_at" in profile:
            raise LookupError("account not found")
        email_key = identity_key_hash("email", "", profile["email_norm"], self.salt)
        first = self.items.query("main", keys.account_partition(aid), sk_prefix=keys.SK_IDENTITY, limit=1).items
        if first:
            return email_key, identity_key_hash(first[0]["provider"], first[0]["subject"], "", self.salt)
        return email_key, identity_key_hash("account", "", aid, self.salt)

    # ---- helpers ---------------------------------------------------------------------------------------------------
    def _reserve_time(self, now) -> dt.datetime:
        now = now or self.clock()
        keys.period_of(now)  # refuses naive datetimes
        if now > self.clock() + FUTURE_SKEW:
            raise ValueError("now is in the future")
        return now

    def _retrying(self, attempt: Callable[[int], object]) -> object:
        """Run `attempt(n)` (read, decide, one conditional transaction) until it does not lose a race."""
        for n in range(self.retry_budget):
            try:
                return attempt(n)
            except (TransactionConflict, IdempotentParameterMismatch):
                time.sleep(self.jitter(n))
        raise Busy(1)

    def _plan(self, account_plan: dict | None) -> tuple[str, dict]:
        """(plan code, plan item). A plan that is not seeded (or lacks its allowance or overage mode) refuses the
        call: never a free use, never an unpriced overage."""
        code = account_plan["plan_code"] if account_plan else DEFAULT_PLAN
        plan = self.items.get(keys.plan_key(code))
        if plan is None or "included_uses" not in plan or "overage_mode" not in plan:
            raise StoreError(f"plan {code!r} is not seeded")
        return code, plan

    @staticmethod
    def _plan_value_check(code: str, plan: dict) -> Check:
        """The allowance and overage mode decided on must still be the plan's when the Tx lands (a reseed cancels)."""
        return Check(keys.plan_key(code), And(Eq("included_uses", plan["included_uses"]),
                                              Eq("overage_mode", plan["overage_mode"])))

    @staticmethod
    def _overage_allowed(account_plan: dict | None, plan: dict, sub: dict | None) -> bool:
        """usage_overage_allowed: a metered plan of the person's own (no account plan = Hatchling, never) and an
        active/trialing subscription on that same plan."""
        return (account_plan is not None and plan["overage_mode"] == "metered" and sub is not None
                and sub.get("status") in PAYING and sub.get("plan_code") == account_plan["plan_code"])

    @staticmethod
    def _plan_check(aid: str, account_plan: dict | None) -> Check:
        """The allowance depends on the plan: its version must not move between the read and the write."""
        key = keys.account_plan_key(aid)
        if account_plan is None:
            return Check(key, NotExists("PK"))
        version = Eq("v", account_plan["v"]) if "v" in account_plan else NotExists("v")
        return Check(key, And(Eq("plan_code", account_plan["plan_code"]), version))

    @staticmethod
    def _counter_ops(deltas: dict[ItemKey, list[int]], versions: dict[ItemKey, dict | None]) -> list[Update]:
        """One Update per counter: `v + 1` always, `reserved` / `consumed` by their deltas. Counters in `versions`
        (the ones a quota decision was made on) are conditioned on the version read; the others only need to exist
        (they are the reservation's own, created by its reserve)."""
        out = []
        for key, (d_reserved, d_consumed) in deltas.items():
            ops = [Set("type", "usage_counter"), Add("v", 1)]
            if d_reserved:
                ops.append(Add("reserved", d_reserved))
            if d_consumed:
                ops.append(Add("consumed", d_consumed))
            if key in versions:
                item = versions[key]
                cond = Eq("v", item["v"]) if item is not None and "v" in item else NotExists("v")
            else:
                cond = Exists("v")
            out.append(Update(key, ops, cond))
        return out

    @staticmethod
    def _event(kind: str, r: dict, ts: dt.datetime, reason: str | None = None) -> Put:
        item = {"type": "usage_event", "kind": kind, "job_id": r["job_id"], "account_id": r["account_id"],
                "ek": r["ek"], "ik": r["ik"], "period": r["period"], "qty": 1, "ts": iso(ts),
                "overage": bool(r.get("overage", False))}
        if reason is not None:
            item["reason"] = reason
        return Put(keys.usage_event_key(r["ek"], iso(ts), kind, r["job_id"]), item, NotExists("PK"))

    def _settle(self, r: dict, kind: str, ts: dt.datetime, reason: str | None,
                deltas: dict[ItemKey, list[int]], also=None) -> list:
        """The reservation update (RESERVED -> CONSUMED / RELEASED) and its event; adds the counter deltas of the
        reservation's own keys and period to `deltas`."""
        ops = [Set("state", CONSUMED if kind == "consume" else RELEASED), Set("settled_at", iso(ts)),
               Remove("GSI1PK"), Remove("GSI1SK")]
        if reason is not None:
            ops.append(Set("reason", reason))
        for key in keys.counter_keys(r["ek"], r["ik"], r["period"]):
            d = deltas.setdefault(key, [0, 0])
            d[0] -= 1
            d[1] += 1 if kind == "consume" else 0
        cond = And(Eq("state", RESERVED), Eq("account_id", r["account_id"]), *([also] if also is not None else []))
        return [Update(keys.reservation_key(r["ek"], r["job_id"]), ops, cond), self._event(kind, r, ts, reason)]

    @staticmethod
    def _new_reservation(aid: str, job_id: str, ek: str, ik: str, period: str, now: dt.datetime, overage: bool,
                         tenant_id: str | None) -> dict:
        reap_after = iso(now + MAX_AGE)
        r = {"type": "reservation", "state": RESERVED, "job_id": job_id, "account_id": aid, "ek": ek, "ik": ik,
             "period": period, "overage": overage, "awaiting_approval": False, "created_at": iso(now),
             "reap_after": reap_after, "GSI1PK": f"REAP#{keys.shard(job_id, REAP_SHARDS)}",
             "GSI1SK": f"{reap_after}#{job_id}"}
        if tenant_id is not None:
            r["tenant_id"] = tenant_id  # the reaper ConditionChecks job_key(tenant_id, job_id)
        return r

    def _held(self, aid: str, job_id: str, ek: str | None = None) -> dict | None:
        """This person's reservation of the job (strongly consistent), or None. `ek` is the email key the job item
        stored at enqueue (Ruling 23): given, the reservation is addressed by it and the live profile is never read,
        so a job still settles after its account was deleted. Without it the key comes from keys_for (LookupError
        for a deleted account)."""
        r = self.items.get(keys.reservation_key(ek if ek is not None else self._keys(aid)[0], job_id))
        return r if r is not None and r["account_id"] == aid else None

    # ---- reserve ---------------------------------------------------------------------------------------------------
    def _plan_reserve(self, aid: str, job_id: str, now: dt.datetime, release: dict | None = None,
                      reason: str | None = None, tenant_id: str | None = None) -> tuple[list, bool]:
        """Read and decide one reserve of `job_id` in the period of `now`; with `release` (a RESERVED reservation of
        the same person) the same transaction releases it first (transfer). Returns (actions, already_reserved)."""
        ek, ik = self._keys(aid)
        period = keys.period_of(now)
        res_key, counter_keys = keys.reservation_key(ek, job_id), keys.counter_keys(ek, ik, period)
        got = self.items.transact_get([res_key, *counter_keys, keys.account_plan_key(aid), keys.subscription_key(aid)])
        existing, counters, account_plan, sub = got[0], got[1:4], got[4], got[5]
        if existing is not None:
            if existing["account_id"] == aid and existing["state"] == RESERVED:
                return [Check(res_key, And(Eq("state", RESERVED), Eq("account_id", aid)))], True
            raise JobAlreadySettled(job_id)
        deltas: dict[ItemKey, list[int]] = {}
        ops: list = []
        if release is not None:
            ops += self._settle(release, "release", now, reason, deltas)
        # usage after the release (if any) that the quota is decided on: the release frees a slot only where its
        # counters are the new reservation's (same keys, same period)
        used = sum((_n(c, "consumed") + _n(c, "reserved") + deltas.get(k, [0, 0])[0]) * sign
                   for k, c, sign in zip(counter_keys, counters, (1, 1, -1)))
        code, plan = self._plan(account_plan)
        overage = False
        if used >= int(plan["included_uses"]) + _union(counters, "granted"):
            if not self._overage_allowed(account_plan, plan, sub):
                raise QuotaExhausted(resets_at(period))
            overage = True
        r = self._new_reservation(aid, job_id, ek, ik, period, now, overage, tenant_id)
        for key in counter_keys:
            deltas.setdefault(key, [0, 0])[0] += 1
        ops += [Put(res_key, r, NotExists("PK")), self._event("reserve", r, now)]
        ops += self._counter_ops(deltas, dict(zip(counter_keys, counters)))
        ops += [self._plan_check(aid, account_plan), self._plan_value_check(code, plan)]
        if overage:
            ops.append(Check(keys.subscription_key(aid), And(In("status", list(PAYING)), Eq("plan_code", code))))
        return ops, False

    def reserve_ops(self, account_id, job_id, now=None, *, tenant_id=None) -> list:
        """The actions of one reserve, for a caller's own transaction (Task 32's enqueue): reservation, three
        version-conditioned counters, account-plan and plan checks, event (and the subscription check on the overage
        path). For the person's own live reservation of the job, only a Check that it is still held. Raises
        QuotaExhausted / JobAlreadySettled; writes nothing. `tenant_id` (the job's) lets the reaper check the job."""
        aid, job_id, tid = str(account_id), str(job_id), _opt(tenant_id)
        check_ledger_call(self.scope, "reserve_ops", aid, job_id, *_given(tid))
        return self._plan_reserve(aid, job_id, self._reserve_time(now), tenant_id=tid)[0]

    def reserve(self, account_id, job_id, now=None, *, tenant_id=None) -> None:
        aid, job_id, tid = str(account_id), str(job_id), _opt(tenant_id)
        check_ledger_call(self.scope, "reserve", aid, job_id, *_given(tid))
        now = self._reserve_time(now)

        def attempt(n: int) -> None:
            ops, already = self._plan_reserve(aid, job_id, now, tenant_id=tid)
            if not already:
                self.items.transact(ops, tx_token(job_id, "reserve", n))

        self._counted(lambda: self._retrying(attempt))

    @staticmethod
    def _counted(fn: Callable[[], object]) -> None:
        try:
            fn()
        except QuotaExhausted:
            obs.USAGE_RESERVATIONS.labels("exhausted").inc()
            raise
        obs.USAGE_RESERVATIONS.labels("ok").inc()

    def transfer(self, account_id, old_job_id, new_job_id, reason, now=None, *, tenant_id=None) -> None:
        """Move a held use from one job to another in ONE transaction (spec 2.1): release(old) + reserve(new). The
        old one is released only if it is still this person's RESERVED reservation; the new one gets the full quota
        check after that release (so in the same period it is net zero; across periods the old period's slot is
        freed and the current one must have room). On QuotaExhausted nothing is written and the old stays held."""
        aid, old, new, tid = str(account_id), str(old_job_id), str(new_job_id), _opt(tenant_id)
        check_ledger_call(self.scope, "transfer", aid, old, new, *_given(tid))
        now = self._reserve_time(now)

        def attempt(n: int) -> None:
            held = self._held(aid, old)
            if old == new:  # release-then-reserve of one job: refused like the SQL (or a plain reserve if unknown)
                if held is not None or self.items.get(keys.reservation_key(self._keys(aid)[0], new)) is not None:
                    raise JobAlreadySettled(new)
                held = None
            live = held if held is not None and held["state"] == RESERVED else None
            ops, already = self._plan_reserve(aid, new, now, release=live, reason=reason, tenant_id=tid)
            if already:  # the new job is held already (a retry after the transfer landed): finish the release only
                if live is None:
                    return
                deltas: dict[ItemKey, list[int]] = {}
                ops = self._settle(live, "release", now, reason, deltas)
                ops += self._counter_ops(deltas, {})
            self.items.transact(ops, tx_token(new, "transfer", n))

        self._counted(lambda: self._retrying(attempt))

    # ---- settle ----------------------------------------------------------------------------------------------------
    def consume(self, account_id, job_id, now=None, *, email_key=None) -> bool:
        """Count the held use. True when counted (now or already); False when the reservation was released first
        (e.g. reaped): the PR went uncounted, so it is logged and counted in USAGE_LOST_CONSUME. Raises
        NoReservation when this person never reserved the job. The use belongs to the reservation's period.
        `email_key`: the key stored on the job item (settles of every kind take it; see _held)."""
        aid, job_id, ek = str(account_id), str(job_id), _opt(email_key)
        check_ledger_call(self.scope, "consume", aid, job_id, *_given(ek))
        ts = now or self.clock()

        def attempt(n: int) -> bool:
            r = self._held(aid, job_id, ek)
            if r is None:
                raise NoReservation("no reservation for job")
            if r["state"] != RESERVED:
                return r["state"] == CONSUMED
            deltas: dict[ItemKey, list[int]] = {}
            ops = self._settle(r, "consume", ts, None, deltas)
            self.items.transact(ops + self._counter_ops(deltas, {}), tx_token(job_id, "consume", n))
            return True

        ok = bool(self._retrying(attempt))
        if not ok:
            obs.USAGE_LOST_CONSUME.inc()
            obs.log(LOG, logging.WARNING, "consume after reservation was released", job_id=job_id)
        return ok

    def release(self, account_id, job_id, reason, *, email_key=None) -> None:
        """Give the held use back; a no-op when the job has no reservation of this person or is already settled."""
        aid, job_id, ek = str(account_id), str(job_id), _opt(email_key)
        check_ledger_call(self.scope, "release", aid, job_id, *_given(ek))

        def attempt(n: int) -> None:
            r = self._held(aid, job_id, ek)
            if r is None or r["state"] != RESERVED:
                return
            deltas: dict[ItemKey, list[int]] = {}
            ops = self._settle(r, "release", self.clock(), reason, deltas)
            self.items.transact(ops + self._counter_ops(deltas, {}), tx_token(job_id, "release", n))

        self._retrying(attempt)

    def mark_awaiting(self, account_id, job_id, *, email_key=None) -> None:
        """A verified fix waiting for a human keeps its reservation until created_at + HOLD_AGE (the reaper's index
        entry moves with it); a no-op for unknown or settled jobs."""
        aid, job_id, ek = str(account_id), str(job_id), _opt(email_key)
        check_ledger_call(self.scope, "mark_awaiting", aid, job_id, *_given(ek))
        r = self._held(aid, job_id, ek)
        if r is None or r["state"] != RESERVED:
            return
        reap_after = iso(_parse(r["created_at"]) + HOLD_AGE)
        try:
            self.items.write(Update(keys.reservation_key(r["ek"], job_id),
                                    [Set("awaiting_approval", True), Set("reap_after", reap_after),
                                     Set("GSI1SK", f"{reap_after}#{job_id}")],
                                    And(Eq("state", RESERVED), Eq("account_id", aid))))
        except ConditionFailed:
            pass  # settled meanwhile

    # ---- status ----------------------------------------------------------------------------------------------------
    def status(self, account_id, now=None) -> UsageStatus:
        aid = str(account_id)
        check_ledger_call(self.scope, "status", aid)
        period = keys.period_of(now or self.clock())

        def attempt(_n: int) -> UsageStatus:
            ek, ik = self._keys(aid)
            got = self.items.transact_get([*keys.counter_keys(ek, ik, period), keys.account_plan_key(aid)])
            counters = got[:3]
            code, plan = self._plan(got[3])
            allowance = int(plan["included_uses"]) + _union(counters, "granted")
            consumed, reserved = _union(counters, "consumed"), _union(counters, "reserved")
            return UsageStatus(allowance, consumed, reserved, max(allowance - consumed - reserved, 0),
                               resets_at(period), code)

        return self._retrying(attempt)

    def is_overage(self, account_id, job_id, *, email_key=None) -> bool:
        """Was this job's use recorded as a metered overage? Only a consumed use counts (a reservation is not yet a
        use), as the legacy read of the consume event's `overage`."""
        aid, job_id, ek = str(account_id), str(job_id), _opt(email_key)
        check_ledger_call(self.scope, "is_overage", aid, job_id, *_given(ek))
        r = self._held(aid, job_id, ek)
        return bool(r is not None and r["state"] == CONSUMED and r.get("overage"))

    # ---- reaper ----------------------------------------------------------------------------------------------------
    def reap(self, now=None, keep=(), max_age=MAX_AGE, hold_age=HOLD_AGE) -> int:
        """Release reservations held longer than `max_age` (`hold_age` while awaiting approval) whose job is not in
        flight; returns how many this run released. System scope only. The REAP# index is only a hint: each candidate
        is re-read and released in its own conditional Tx (see the module docstring). A reservation that keeps
        conflicting is left for the next run; any other error propagates (the next run finishes the job)."""
        check_ledger_call(self.scope, "reap")
        if max_age is None or hold_age is None:
            raise ValueError("ages required")
        now = self._reserve_time(now)
        keep = {str(k) for k in keep or ()}
        # reap_after is created_at + MAX_AGE (HOLD_AGE when awaiting): widen the index bound for shorter ages
        slack = max(MAX_AGE - max_age, HOLD_AGE - hold_age, dt.timedelta(0))
        bound = f"{iso(now + slack)}#"  # sorts after every `<ts>#job` with ts < bound, before ts == bound
        # concurrent reapers send identical releases; one token per run keeps a peer's commit from being
        # acknowledged to this run as its own (an idempotent replay), so each run counts only what it released
        run, released = uuid.uuid4().hex, 0
        for shard in range(REAP_SHARDS):
            start = None
            while True:
                page = self.items.query("ledger", f"REAP#{shard}", index="GSI1", sk_lt=bound, start=start)
                for row in page.items:
                    if not row.get("ek") or not row.get("job_id"):
                        continue
                    released += self._reap_one(row["ek"], row["job_id"], now, keep, max_age, hold_age, run)
                if page.next is None:
                    break
                start = page.next
        return released

    def _reap_one(self, ek: str, job_id: str, now: dt.datetime, keep: set, max_age, hold_age, run: str) -> int:
        def attempt(n: int) -> int:
            r = self.items.get(keys.reservation_key(ek, job_id))
            if r is None or r.get("state") != RESERVED or r["job_id"] in keep:
                return 0
            awaiting = bool(r.get("awaiting_approval", False))
            if not _parse(r["created_at"]) < now - (hold_age if awaiting else max_age):
                return 0
            tenant = r.get("tenant_id")
            if tenant is not None and _job_live(self.items.get(keys.job_key(tenant, job_id)), now):
                return 0
            deltas: dict[ItemKey, list[int]] = {}
            ops = self._settle(r, "release", now, "reaped", deltas, also=Eq("awaiting_approval", awaiting))
            ops += self._counter_ops(deltas, {})
            if tenant is not None:
                ops.append(Check(keys.job_key(tenant, job_id), job_not_live(now)))
            self.items.transact(ops, tx_token(job_id, f"reap:{run}", n))
            return 1

        try:
            return int(self._retrying(attempt))
        except Busy:
            obs.log(LOG, logging.WARNING, "reaper left a contended reservation for the next run", job_id=job_id)
            return 0

    # ---- "request more uses" ---------------------------------------------------------------------------------------
    def request_more(self, account_id, message) -> str:
        """File a request for more uses; at most one pending per person (either allowance key), else RequestPending.
        Returns the request id."""
        aid = str(account_id)
        check_ledger_call(self.scope, "request_more", aid)
        if not isinstance(message, str) or len(message) > MAX_REQUEST_MESSAGE:
            raise ValueError(f"message must be text of at most {MAX_REQUEST_MESSAGE} characters")
        ek, ik = self._keys(aid)
        rid, created = str(uuid.uuid4()), iso(self.clock())
        sentinels = keys.pending_request_keys(ek, ik)

        def attempt(n: int) -> None:
            if any(self.items.transact_get(list(sentinels))):
                raise RequestPending()
            req = {"type": "usage_request", "request_id": rid, "account_id": aid, "ek": ek, "ik": ik,
                   "message": message, "status": "pending", "created_at": created,
                   "GSI1PK": "REQS#pending", "GSI1SK": f"{created}#{rid}"}
            mark = {"type": "usage_request_pending", "request_id": rid}
            self.items.transact([Put(keys.usage_request_key(ek, rid), req, NotExists("PK")),
                                 Put(keys.usage_request_ref_key(rid), {"type": "usage_request_ref", "ek": ek},
                                     NotExists("PK")),
                                 *(Put(k, mark, NotExists("PK")) for k in sentinels)],
                                tx_token(rid, "request", n))

        self._retrying(attempt)
        self._audit(None, _actor(aid), "usage.request", rid, {"account_id": aid})
        return rid

    def list_requests(self, status="pending") -> list[dict]:
        """Requests in `status`, oldest first (system scope). Found through the REQS# index (eventually consistent),
        each re-read from the table: a request decided meanwhile is not listed under its old status."""
        check_ledger_call(self.scope, "list_requests")
        if status not in REQUEST_STATUSES:
            return []
        out, start = [], None
        while True:
            page = self.items.query("ledger", f"REQS#{status}", index="GSI1", start=start)
            for row in page.items:
                r = self.items.get(keys.usage_request_key(row["ek"], row["request_id"]))
                if r is not None and r["status"] == status:
                    out.append({"id": r["request_id"], "account_id": r["account_id"], "message": r["message"],
                                "status": r["status"], "decided_by": r.get("decided_by"),
                                "granted_qty": int(r["granted_qty"]) if "granted_qty" in r else None,
                                "created_at": r["created_at"]})
            if page.next is None:
                break
            start = page.next
        return sorted(out, key=lambda r: (r["created_at"], r["id"]))

    def _pending_request(self, rid: str) -> dict:
        ref = self.items.get(keys.usage_request_ref_key(rid))
        r = self.items.get(keys.usage_request_key(ref["ek"], rid)) if ref is not None else None
        if r is None or r["status"] != "pending":
            raise NoPendingRequest(rid)
        return r

    def _decide(self, rid: str, status: str, admin: str, now: dt.datetime, extra: list) -> dict:
        """Ops deciding the pending request `rid` (condition `status = pending`), its sentinels removed."""
        r = self._pending_request(rid)
        sets = [Set("status", status), Set("decided_by", admin), Set("decided_at", iso(now)),
                Set("GSI1PK", f"REQS#{status}")]
        mine = Or(NotExists("PK"), Eq("request_id", rid))
        ops = [Update(keys.usage_request_key(r["ek"], rid), sets + extra, Eq("status", "pending")),
               *(Delete(k, mine) for k in keys.pending_request_keys(r["ek"], r["ik"]))]
        return {"request": r, "ops": ops}

    def grant(self, request_id, qty, admin, now=None) -> None:
        """Mint `qty` extra uses against a recorded pending request (system scope; the deciding admin is recorded), for
        the requester's keys in the period of `now`. A request that is unknown or already decided raises
        NoPendingRequest, so a replay never grants twice."""
        rid = str(request_id)
        check_ledger_call(self.scope, "grant", rid)
        now = self._reserve_time(now)
        if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0 or not admin:
            raise ValueError("a positive quantity and the deciding admin are required")
        decided: dict = {}

        def attempt(n: int) -> None:
            d = self._decide(rid, "granted", admin, now, [Set("granted_qty", qty)])
            r, period = d["request"], keys.period_of(now)
            counters = [Update(k, [Set("type", "usage_counter"), Add("granted", qty), Add("v", 1)])
                        for k in keys.counter_keys(r["ek"], r["ik"], period)]
            event = {"type": "usage_event", "kind": "grant", "request_id": rid, "account_id": r["account_id"],
                     "ek": r["ek"], "ik": r["ik"], "period": period, "qty": qty, "ts": iso(now),
                     "reason": f"request {rid}", "overage": False}
            ev = Put(keys.usage_event_key(r["ek"], iso(now), "grant", rid), event, NotExists("PK"))
            self.items.transact(d["ops"] + counters + [ev], tx_token(rid, "grant", n))
            decided.update(r)

        self._retrying(attempt)
        self._audit(None, admin, "usage.grant", rid, {"account_id": decided["account_id"], "granted_qty": qty})

    def decline(self, request_id, admin) -> None:
        """Decline a pending request (system scope); the person may file again. Unknown or decided: NoPendingRequest."""
        rid = str(request_id)
        check_ledger_call(self.scope, "decline", rid)
        if not admin:
            raise ValueError("the deciding admin is required")
        decided: dict = {}

        def attempt(n: int) -> None:
            d = self._decide(rid, "declined", admin, self.clock(), [])
            self.items.transact(d["ops"], tx_token(rid, "decline", n))
            decided.update(d["request"])

        self._retrying(attempt)
        self._audit(None, admin, "usage.decline", rid, {"account_id": decided["account_id"], "granted_qty": 0})
