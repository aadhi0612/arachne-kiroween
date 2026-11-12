"""UsageLedger on the ItemStore (spec 2.1): one PR = one use, the plan's included uses (Hatchling: 3) per person per UTC
calendar month, counted over every account sharing the person's email key OR identity key.

Items (ledger table, keys from store/keys.py):
  U#E#ek/P#<yyyy-mm>, U#I#ik/P#<yyyy-mm>, U#P#ek#ik/P#<yyyy-mm>   counters: consumed, reserved, granted, v
  U#E#ek/R#<job>     reservation: state RESERVED|CONSUMED|RELEASED, period (fixed at reserve), ek, ik, account_id,
                     job_id, overage, awaiting_approval, created_at, reap_after, settled_at, reason; while RESERVED
                     also GSI1 `REAP#<shard(job)>` / `<reap_after>#<job>` (the reaper's index, Task 31)
  U#E#ek/EV#<ts>#<kind>#<job>   append-only usage event (never updated)
and reads billing `A#a/PLAN` (plan_code, v; absent = hatchling) and `PLAN#<code>/PLAN` (included_uses).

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
reserves re-read. Transaction tokens are `uuid5(NAMESPACE_URL, "<job>:<op>:<attempt>")`: they make an SDK retry of
one attempt idempotent; logical idempotency comes from the item-state conditions (a reserve retried after a lost
response finds its reservation and returns). A token reused with other parameters is re-read like a conflict.

The guards of the SQL definer functions are Python checks here: scope (store.scopes.check_ledger_call) and "reserve
time not more than 5 minutes ahead of the clock". Overage (metered plans), the reaper, usage requests and grants are
Task 31; reservations already carry `overage` (False), `reap_after` and the GSI1 entry they need.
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
from remediation.store.item.accounts import iso
from remediation.store.items import (
    Add,
    And,
    Check,
    Eq,
    Exists,
    ItemKey,
    ItemStore,
    NotExists,
    Put,
    Remove,
    Set,
    Update,
)
from remediation.store.scopes import Scope, check_ledger_call

LOG = logging.getLogger("remediation.metering")
UTC = dt.timezone.utc
RETRY_BUDGET = 25
MAX_AGE = dt.timedelta(minutes=40)  # a held use with no live job is reaped after this (Task 31)
HOLD_AGE = dt.timedelta(days=7)  # ... or after this while a verified fix awaits approval (Ruling 4)
FUTURE_SKEW = dt.timedelta(minutes=5)  # usage_assert_not_future
DEFAULT_PLAN = "hatchling"  # no account-plan item means Hatchling
RESERVED, CONSUMED, RELEASED = "RESERVED", "CONSUMED", "RELEASED"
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


def _n(item: dict | None, field: str) -> int:
    return int(item.get(field, 0)) if item else 0


def _union(counters: list[dict | None], field: str) -> int:
    """C(E) + C(I) - C(P) for one counter field."""
    e, i, p = (_n(c, field) for c in counters)
    return e + i - p


class ItemLedger:
    def __init__(self, items: ItemStore, scope: Scope, salt: bytes, clock: Callable[[], dt.datetime] | None = None,
                 retry_budget: int = RETRY_BUDGET, jitter: Callable[[int], float] = full_jitter):
        if retry_budget < 1:
            raise ValueError("retry_budget must be at least 1")
        self.items, self.scope, self.salt = items, scope, salt
        self.clock = clock or (lambda: dt.datetime.now(UTC))
        self.retry_budget, self.jitter = retry_budget, jitter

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

    def _allowance(self, account_plan: dict | None) -> tuple[int, str]:
        """(included uses, plan code). A plan that is not seeded refuses the call: never a free use."""
        code = account_plan["plan_code"] if account_plan else DEFAULT_PLAN
        plan = self.items.get(keys.plan_key(code))
        if plan is None or "included_uses" not in plan:
            raise StoreError(f"plan {code!r} is not seeded")
        return int(plan["included_uses"]), code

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
                deltas: dict[ItemKey, list[int]]) -> list:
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
        cond = And(Eq("state", RESERVED), Eq("account_id", r["account_id"]))
        return [Update(keys.reservation_key(r["ek"], r["job_id"]), ops, cond), self._event(kind, r, ts, reason)]

    @staticmethod
    def _new_reservation(aid: str, job_id: str, ek: str, ik: str, period: str, now: dt.datetime) -> dict:
        reap_after = iso(now + MAX_AGE)
        return {"type": "reservation", "state": RESERVED, "job_id": job_id, "account_id": aid, "ek": ek, "ik": ik,
                "period": period, "overage": False, "awaiting_approval": False, "created_at": iso(now),
                "reap_after": reap_after, "GSI1PK": f"REAP#{keys.shard(job_id)}", "GSI1SK": f"{reap_after}#{job_id}"}

    def _held(self, aid: str, job_id: str) -> dict | None:
        """This person's reservation of the job (strongly consistent), or None."""
        r = self.items.get(keys.reservation_key(self._keys(aid)[0], job_id))
        return r if r is not None and r["account_id"] == aid else None

    # ---- reserve ---------------------------------------------------------------------------------------------------
    def _plan_reserve(self, aid: str, job_id: str, now: dt.datetime, release: dict | None = None,
                      reason: str | None = None) -> tuple[list, bool]:
        """Read and decide one reserve of `job_id` in the period of `now`; with `release` (a RESERVED reservation of
        the same person) the same transaction releases it first (transfer). Returns (actions, already_reserved)."""
        ek, ik = self._keys(aid)
        period = keys.period_of(now)
        res_key, counter_keys = keys.reservation_key(ek, job_id), keys.counter_keys(ek, ik, period)
        got = self.items.transact_get([res_key, *counter_keys, keys.account_plan_key(aid)])
        existing, counters, account_plan = got[0], got[1:4], got[4]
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
        included, _code = self._allowance(account_plan)
        if used >= included + _union(counters, "granted"):
            raise QuotaExhausted(resets_at(period))
        r = self._new_reservation(aid, job_id, ek, ik, period, now)
        for key in counter_keys:
            deltas.setdefault(key, [0, 0])[0] += 1
        ops += [Put(res_key, r, NotExists("PK")), self._event("reserve", r, now)]
        ops += self._counter_ops(deltas, dict(zip(counter_keys, counters)))
        ops.append(self._plan_check(aid, account_plan))
        return ops, False

    def reserve_ops(self, account_id, job_id, now=None) -> list:
        """The actions of one reserve, for a caller's own transaction (Task 32's enqueue): reservation, three
        version-conditioned counters, plan check and event. For the person's own live reservation of the job, only a
        Check that it is still held. Raises QuotaExhausted / JobAlreadySettled; writes nothing."""
        aid, job_id = str(account_id), str(job_id)
        check_ledger_call(self.scope, "reserve_ops", aid, job_id)
        return self._plan_reserve(aid, job_id, self._reserve_time(now))[0]

    def reserve(self, account_id, job_id, now=None) -> None:
        aid, job_id = str(account_id), str(job_id)
        check_ledger_call(self.scope, "reserve", aid, job_id)
        now = self._reserve_time(now)

        def attempt(n: int) -> None:
            ops, already = self._plan_reserve(aid, job_id, now)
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

    def transfer(self, account_id, old_job_id, new_job_id, reason, now=None) -> None:
        """Move a held use from one job to another in ONE transaction (spec 2.1): release(old) + reserve(new). The
        old one is released only if it is still this person's RESERVED reservation; the new one gets the full quota
        check after that release (so in the same period it is net zero; across periods the old period's slot is
        freed and the current one must have room). On QuotaExhausted nothing is written and the old stays held."""
        aid, old, new = str(account_id), str(old_job_id), str(new_job_id)
        check_ledger_call(self.scope, "transfer", aid, old, new)
        now = self._reserve_time(now)

        def attempt(n: int) -> None:
            held = self._held(aid, old)
            if old == new:  # release-then-reserve of one job: refused like the SQL (or a plain reserve if unknown)
                if held is not None or self.items.get(keys.reservation_key(self._keys(aid)[0], new)) is not None:
                    raise JobAlreadySettled(new)
                held = None
            live = held if held is not None and held["state"] == RESERVED else None
            ops, already = self._plan_reserve(aid, new, now, release=live, reason=reason)
            if already:  # the new job is held already (a retry after the transfer landed): finish the release only
                if live is None:
                    return
                deltas: dict[ItemKey, list[int]] = {}
                ops = self._settle(live, "release", now, reason, deltas)
                ops += self._counter_ops(deltas, {})
            self.items.transact(ops, tx_token(new, "transfer", n))

        self._counted(lambda: self._retrying(attempt))

    # ---- settle ----------------------------------------------------------------------------------------------------
    def consume(self, account_id, job_id, now=None) -> bool:
        """Count the held use. True when counted (now or already); False when the reservation was released first
        (e.g. reaped): the PR went uncounted, so it is logged and counted in USAGE_LOST_CONSUME. Raises
        NoReservation when this person never reserved the job. The use belongs to the reservation's period."""
        aid, job_id = str(account_id), str(job_id)
        check_ledger_call(self.scope, "consume", aid, job_id)
        ts = now or self.clock()

        def attempt(n: int) -> bool:
            r = self._held(aid, job_id)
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

    def release(self, account_id, job_id, reason) -> None:
        """Give the held use back; a no-op when the job has no reservation of this person or is already settled."""
        aid, job_id = str(account_id), str(job_id)
        check_ledger_call(self.scope, "release", aid, job_id)

        def attempt(n: int) -> None:
            r = self._held(aid, job_id)
            if r is None or r["state"] != RESERVED:
                return
            deltas: dict[ItemKey, list[int]] = {}
            ops = self._settle(r, "release", self.clock(), reason, deltas)
            self.items.transact(ops + self._counter_ops(deltas, {}), tx_token(job_id, "release", n))

        self._retrying(attempt)

    def mark_awaiting(self, account_id, job_id) -> None:
        """A verified fix waiting for a human keeps its reservation until created_at + HOLD_AGE (the reaper's index
        entry moves with it); a no-op for unknown or settled jobs."""
        aid, job_id = str(account_id), str(job_id)
        check_ledger_call(self.scope, "mark_awaiting", aid, job_id)
        r = self._held(aid, job_id)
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
            included, code = self._allowance(got[3])
            allowance = included + _union(counters, "granted")
            consumed, reserved = _union(counters, "consumed"), _union(counters, "reserved")
            return UsageStatus(allowance, consumed, reserved, max(allowance - consumed - reserved, 0),
                               resets_at(period), code)

        return self._retrying(attempt)
