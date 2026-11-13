"""UsageLedger on items (spec 2.1): the shared contract (store_contract.LEDGER_CASES) over Postgres (the legacy Ledger
behind the port), the in-memory item engine and DynamoDB Local, plus the item-only mechanics: version-conditioned
transactions, the retry budget, deterministic transaction tokens, lost responses and the reservation layout the
reaper (Task 31) will rely on. Replaces test_usage_sql.py for item backends (that file stays until Task 67)."""
import datetime as dt
import uuid

import pytest

from remediation.metering.ledger import JobAlreadySettled, NoPendingRequest, QuotaExhausted, RequestPending
from remediation.store import keys
from remediation.store.errors import Busy, IdempotentParameterMismatch, StoreError, TransactionConflict
from remediation.store.item.ledger import tx_token
from remediation.store.items import Check
from remediation.store.scopes import PersonScope, SystemScope
from store_contract import (  # noqa: F401  (store_backend is a fixture)
    LEDGER_CASES,
    LNOW,
    SALT,
    ItemHooks,
    _job,
    _led,
    _payer,
    _race,
    run_ledger_contract,
    store_backend,
)

UTC = dt.timezone.utc


@pytest.mark.parametrize("name", sorted(LEDGER_CASES))
def test_ledger_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    LEDGER_CASES[name](store, hooks)


def test_run_ledger_contract_runs_every_case(store_backend):  # noqa: F811
    run_ledger_contract(*store_backend)


# Item backends only -------------------------------------------------------------------------------------------------
@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_store(request):
    from remediation.store.factory import open_store
    if request.param == "memory":
        return open_store("memory", salt=SALT)
    return open_store("dynamodb", client=request.getfixturevalue("dynamodb_local").client, env="local", salt=SALT)


class Wrapped:
    """An ItemStore proxy whose `transact` can be intercepted; everything else goes to the real store."""

    def __init__(self, real, transact):
        self._real, self._transact = real, transact

    def transact(self, actions, token=None):
        return self._transact(self._real, actions, token)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _item_ledger(store, aid, items=None, **kw):
    from remediation.store.item.ledger import ItemLedger
    kw.setdefault("jitter", lambda n: 0.0)
    return ItemLedger(items or store.items, PersonScope(aid), SALT, store.clock, **kw)


def _lose_next_response(store):
    """The next transaction commits, then its response is lost (the caller sees an error)."""
    lost = ConnectionError("response lost after commit")
    if hasattr(store.items, "fail_next"):
        store.items.fail_next("transact", lost, after=True)
        return
    real = store.items.transact

    def transact(actions, token=None):
        store.items.transact = real
        real(actions, token)
        raise lost

    store.items.transact = transact


def _setup(store):
    h = ItemHooks("items", store)
    return h, _payer(store, h)


def test_retry_budget_exhaustion_raises_busy_not_quota(item_store):
    """A store whose every transaction conflicts: after 25 attempts the ledger raises Busy (retryable), never
    QuotaExhausted, and leaves no reservation behind."""
    h, aid = _setup(item_store)
    calls = []

    def always_conflict(real, actions, token):
        calls.append(token)
        raise TransactionConflict(["ConditionalCheckFailed"] + [None] * (len(actions) - 1))

    led, j = _item_ledger(item_store, aid, Wrapped(item_store.items, always_conflict)), _job()
    with pytest.raises(Busy) as ei:
        led.reserve(aid, j, LNOW)
    assert not isinstance(ei.value, QuotaExhausted) and ei.value.retry_after_s == 1
    assert len(calls) == 25 and len(set(calls)) == 25
    assert h.reservation(aid, j) is None and h.reservation_states(aid) == []
    led3 = _item_ledger(item_store, aid, Wrapped(item_store.items, always_conflict), retry_budget=3)
    calls.clear()
    with pytest.raises(Busy):
        led3.reserve(aid, j, LNOW)
    assert len(calls) == 3


def test_transaction_tokens_are_uuid5_of_job_op_attempt(item_store):
    h, aid = _setup(item_store)
    seen = []

    def spy(real, actions, token):
        seen.append(token)
        return real.transact(actions, token)

    led, j = _item_ledger(item_store, aid, Wrapped(item_store.items, spy)), _job()
    led.reserve(aid, j, LNOW)
    led.consume(aid, j, LNOW)
    assert seen == [str(uuid.uuid5(uuid.NAMESPACE_URL, f"{j}:reserve:0")),
                    str(uuid.uuid5(uuid.NAMESPACE_URL, f"{j}:consume:0"))]

    first = []

    def conflict_once(real, actions, token):
        first.append(token)
        if len(first) == 1:
            raise TransactionConflict([None, "ConditionalCheckFailed"])
        return real.transact(actions, token)

    j2 = _job()
    _item_ledger(item_store, aid, Wrapped(item_store.items, conflict_once)).reserve(aid, j2, LNOW)
    assert first == [str(uuid.uuid5(uuid.NAMESPACE_URL, f"{j2}:reserve:{n}")) for n in (0, 1)]


def test_reservation_item_layout(item_store):
    """What Task 31's reaper and is_overage read: period, keys, account, state, overage, created/reap_after and the
    sparse GSI1 REAP#<shard> entry, present only while the reservation is held."""
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    ek, ik = led.keys_for(aid)
    led.reserve(aid, j, LNOW)
    r = item_store.items.get(keys.reservation_key(ek, j))
    assert {k: r[k] for k in ("type", "state", "period", "ek", "ik", "account_id", "job_id", "overage",
                              "awaiting_approval", "created_at", "reap_after", "GSI1PK", "GSI1SK")} == {
        "type": "reservation", "state": "RESERVED", "period": "2026-10", "ek": ek, "ik": ik, "account_id": aid,
        "job_id": j, "overage": False, "awaiting_approval": False, "created_at": "2026-10-15T12:00:00.000000Z",
        "reap_after": "2026-10-15T12:40:00.000000Z", "GSI1PK": f"REAP#{keys.shard(j)}",
        "GSI1SK": f"2026-10-15T12:40:00.000000Z#{j}"}
    led.consume(aid, j, LNOW + dt.timedelta(minutes=3))
    r = item_store.items.get(keys.reservation_key(ek, j))
    assert r["state"] == "CONSUMED" and "GSI1PK" not in r and "GSI1SK" not in r
    assert r["settled_at"] == "2026-10-15T12:03:00.000000Z"
    evs = h._all("ledger", f"U#E#{ek}", "EV#")
    assert {(e["kind"], e["job_id"], e["period"], e["account_id"], e["ek"], e["ik"]) for e in evs} == {
        ("reserve", j, "2026-10", aid, ek, ik), ("consume", j, "2026-10", aid, ek, ik)}
    j2 = _job()
    led.reserve(aid, j2, LNOW)
    led.release(aid, j2, "pr failed")
    r2 = item_store.items.get(keys.reservation_key(ek, j2))
    assert (r2["state"], r2["reason"]) == ("RELEASED", "pr failed") and "GSI1PK" not in r2


def test_lost_response_after_commit_retries_are_idempotent(item_store):
    """Each call's transaction commits but the caller sees an error (fail_next(after=True) on memory, a wrapper on
    DynamoDB Local); calling again settles to exactly one use, with no duplicate events."""
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        led.reserve(aid, j, LNOW)
    led.reserve(aid, j, LNOW)
    assert led.status(aid, LNOW).reserved == 1 and h.usage_kinds(aid, j) == ["reserve"]
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        led.consume(aid, j, LNOW)
    assert led.consume(aid, j, LNOW) is True
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved) == (1, 0) and h.usage_kinds(aid, j) == ["reserve", "consume"]
    j2, j3 = _job(), _job()
    led.reserve(aid, j2, LNOW)
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        led.transfer(aid, j2, j3, "superseded", LNOW)
    led.transfer(aid, j2, j3, "superseded", LNOW)
    assert h.reservation(aid, j2)["state"] == "RELEASED" and h.reservation(aid, j3)["state"] == "RESERVED"
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        led.release(aid, j3, "failed")
    led.release(aid, j3, "failed")
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved, s.remaining) == (1, 0, 2)
    assert h.usage_kinds(aid, j3) == ["reserve", "release"] and h.usage_kinds(aid, j2) == ["reserve", "release"]
    c = h.counters(aid, "2026-10")
    assert all((c[k]["consumed"], c[k]["reserved"]) == (1, 0) for k in "EIP")


def test_token_mismatch_is_reread_not_failed(item_store):
    """A token already used with other parameters (e.g. a concurrent caller of the same job and attempt) makes the
    ledger re-read and decide again with the next attempt's token."""
    h, aid = _setup(item_store)
    calls = []

    def mismatch_once(real, actions, token):
        calls.append(token)
        if len(calls) == 1:
            raise IdempotentParameterMismatch("token reused")
        return real.transact(actions, token)

    led, j = _item_ledger(item_store, aid, Wrapped(item_store.items, mismatch_once)), _job()
    led.reserve(aid, j, LNOW)
    assert len(calls) == 2 and h.reservation(aid, j)["state"] == "RESERVED"


def test_memory_threads_race_consume_release_and_reserve():
    """Memory engine, many threads: consumes, releases and reserves of one person interleave; the counters always
    equal the reservation states (no lost update), and the allowance is never exceeded."""
    from remediation.store.factory import open_store
    store = open_store("memory", salt=SALT)
    h, aid = _setup(store)
    led = _led(store, aid)
    held = [_job() for _ in range(3)]
    for j in held:
        led.reserve(aid, j, LNOW)
    fns = [lambda: led.consume(aid, held[0], LNOW)] * 5 + [lambda: led.release(aid, held[1], "x")] * 5
    fns += [lambda: led.reserve(aid, _job(), LNOW)] * 10
    _, errors = _race(fns)
    assert all(e is None or isinstance(e, (QuotaExhausted, Busy)) for e in errors), errors
    states = h.reservation_states(aid)
    held_now = states.count("RESERVED")  # held[2], plus a new reserve that ran after the release (if any)
    assert states.count("CONSUMED") == 1 and 1 <= held_now <= 2 and held_now == errors[10:].count(None) + 1
    c = h.counters(aid, "2026-10")
    for k in "EIP":
        assert (c[k]["consumed"], c[k]["reserved"]) == (1, held_now)


def test_identity_key_shared_union(item_store):
    """Inclusion-exclusion across the identity key: two people whose email keys differ but whose identity key is the
    same (the delete-and-resign-up shape) share one allowance."""
    h, a = _setup(item_store)
    b = _payer(item_store, h)
    from remediation.store.item.ledger import ItemLedger

    class Keyed(ItemLedger):
        def _keys(self, account_id):
            return {a: (f"ekA-{ik}", ik), b: (f"ekB-{ik}", ik)}[account_id]

    ik = str(uuid.uuid4())
    la = Keyed(item_store.items, PersonScope(a), SALT, item_store.clock, jitter=lambda n: 0.0)
    lb = Keyed(item_store.items, PersonScope(b), SALT, item_store.clock, jitter=lambda n: 0.0)
    ja = _job()
    la.reserve(a, ja, LNOW)
    la.consume(a, ja, LNOW)
    lb.reserve(b, _job(), LNOW)
    lb.reserve(b, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        la.reserve(a, _job(), LNOW)
    assert (la.status(a, LNOW).consumed, la.status(a, LNOW).reserved) == (1, 2)
    assert lb.status(b, LNOW).remaining == 0


def test_missing_plan_fails_closed(item_store):
    """No plan item to read the allowance from: the reserve is refused (never a free use)."""
    from remediation.store.items import Delete, Put
    h, aid = _setup(item_store)
    item_store.items.write(Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": "nosuchplan",
                                                            "v": 1}))
    with pytest.raises(StoreError):
        _led(item_store, aid).reserve(aid, _job(), LNOW)
    assert h.reservation_states(aid) == []
    item_store.items.write(Delete(keys.account_plan_key(aid)))
    _led(item_store, aid).reserve(aid, _job(), LNOW)


def _interpose_at(store, key, fn):
    """A wrapped ItemStore that runs `fn()` just before the first transaction touching item `key`."""
    fired = []

    def transact(real, actions, tok):
        if not fired and any(a.key == key for a in actions):
            fired.append(fn())
        return real.transact(actions, tok)

    return Wrapped(store.items, transact), fired


def _interpose_once(store, fn):
    """A wrapped ItemStore whose first transaction is preceded by `fn()` (a write landing between the ledger's read
    and its write)."""
    fired = []

    def transact(real, actions, token):
        if not fired:
            fired.append(fn())
        return real.transact(actions, token)

    return Wrapped(store.items, transact), fired


def test_plan_change_between_read_and_write_cancels(item_store):
    """The account plan is a ConditionCheck on its version: a downgrade landing between the read and the write of
    the 4th reserve (read under a 5-use plan) cancels it; the re-read sees Hatchling's 3 and refuses."""
    from remediation.store.items import Put
    h, aid = _setup(item_store)
    item_store.items.write(Put(keys.plan_key("weaverx"), {"type": "plan", "code": "weaverx", "included_uses": 5,
                                                         "overage_mode": "blocked"}))
    item_store.items.write(Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": "weaverx", "v": 1}))
    led = _led(item_store, aid)
    for _ in range(3):
        led.reserve(aid, _job(), LNOW)
    items, fired = _interpose_once(item_store, lambda: item_store.items.write(
        Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": "hatchling", "v": 2})))
    with pytest.raises(QuotaExhausted):
        _item_ledger(item_store, aid, items).reserve(aid, _job(), LNOW)
    assert fired
    s = led.status(aid, LNOW)
    assert (s.allowance, s.plan, s.reserved) == (3, "hatchling", 3)


@pytest.mark.parametrize("shared", ["email", "identity"])
def test_reserve_racing_between_read_and_write_never_exceeds(item_store, shared):
    """Deterministic race: another account sharing one allowance key reserves the last slot between this reserve's
    read and its write. The counter version conditions cancel the stale write; the re-read refuses."""
    from remediation.store.item.ledger import ItemLedger
    h, a = _setup(item_store)
    b = _payer(item_store, h)
    tag = str(uuid.uuid4())
    ks = {a: (f"ekA-{tag}", f"ikA-{tag}"),
          b: (f"ekA-{tag}", f"ikB-{tag}") if shared == "email" else (f"ekB-{tag}", f"ikA-{tag}")}

    class Keyed(ItemLedger):
        def _keys(self, account_id):
            return ks[account_id]

    def led(aid, items=None):
        return Keyed(items or item_store.items, PersonScope(aid), SALT, item_store.clock, jitter=lambda n: 0.0)

    for _ in range(2):
        led(a).reserve(a, _job(), LNOW)
    items, fired = _interpose_once(item_store, lambda: led(b).reserve(b, _job(), LNOW))
    with pytest.raises(QuotaExhausted):
        led(a, items).reserve(a, _job(), LNOW)
    assert fired == [None]
    assert led(a).status(a, LNOW).reserved == 3 == led(b).status(b, LNOW).reserved


@pytest.mark.parametrize("first", ["release", "consume"])
def test_settle_racing_settle_exactly_one_wins(item_store, first):
    """A release (e.g. the reaper's) lands between a consume's read and its write, or a consume between a release's:
    the `state = RESERVED` condition lets exactly one settle the reservation; the loser re-reads (consume -> False,
    release -> no-op) and the counters move once."""
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    led.reserve(aid, j, LNOW)
    if first == "release":
        items, fired = _interpose_once(item_store, lambda: led.release(aid, j, "reaped"))
        assert _item_ledger(item_store, aid, items).consume(aid, j, LNOW) is False
        state, consumed = "RELEASED", 0
    else:
        items, fired = _interpose_once(item_store, lambda: led.consume(aid, j, LNOW))
        _item_ledger(item_store, aid, items).release(aid, j, "failed")
        state, consumed = "CONSUMED", 1
    assert fired and h.reservation(aid, j)["state"] == state
    c = h.counters(aid, "2026-10")
    assert all((c[k]["consumed"], c[k]["reserved"]) == (consumed, 0) for k in "EIP")
    assert len(h.usage_kinds(aid, j)) == 2


def test_reserve_ops_builds_one_atomic_reserve(item_store):
    """reserve_ops returns the conditioned actions for Task 32's enqueue transaction without writing; for a live
    reservation of the same person it returns only a check of that reservation."""
    from remediation.store.item.ledger import ItemLedger
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    ops = led.reserve_ops(aid, j, LNOW)
    assert h.reservation(aid, j) is None and len(ops) == 7  # reservation, 3 counters, 2 plan checks, event
    item_store.items.transact(ops)
    assert h.reservation(aid, j)["state"] == "RESERVED" and led.status(aid, LNOW).reserved == 1
    again = led.reserve_ops(aid, j, LNOW)
    assert len(again) == 1 and isinstance(again[0], Check)
    led.consume(aid, j, LNOW)
    with pytest.raises(JobAlreadySettled):
        led.reserve_ops(aid, j, LNOW)
    assert isinstance(led, ItemLedger)


def test_system_scope_may_act_for_a_person(item_store):
    """Like the Postgres wrapper: the worker / reaper (system scope) settles a person's reservation."""
    h, aid = _setup(item_store)
    j = _job()
    _led(item_store, aid).reserve(aid, j, LNOW)
    sysled = item_store.bind(SystemScope("worker")).ledger
    sysled.mark_awaiting(aid, j)
    assert sysled.consume(aid, j, LNOW) is True and h.reservation(aid, j)["state"] == "CONSUMED"


# Task 31: reaper, requests, grants, overage (item backends) ---------------------------------------------------------
REAPED_AT = LNOW + dt.timedelta(minutes=41)
ADMIN = "ops@admin"


def _sys(store, items=None, **kw):
    from remediation.store.item.ledger import ItemLedger
    kw.setdefault("jitter", lambda n: 0.0)
    return ItemLedger(items or store.items, SystemScope("reaper"), SALT, store.clock, audit=store.audit, **kw)


def _res_key(led, aid, j):
    return keys.reservation_key(led.keys_for(aid)[0], j)


def _weaver(store, h):
    """A person on Weaver (25 uses, no subscription): room for many held uses."""
    aid = _payer(store, h)
    h.plant_plan_only(aid, "weaver")
    return aid


def test_reservation_records_its_tenant_for_the_job_check(item_store):
    h, aid = _setup(item_store)
    led, t, j = _led(item_store, aid), str(uuid.uuid4()), _job()
    led.reserve(aid, j, LNOW, tenant_id=t)
    assert h.reservation(aid, j)["item"]["tenant_id"] == t
    ops = led.reserve_ops(aid, _job(), LNOW, tenant_id=t)
    assert [a.item["tenant_id"] for a in ops if getattr(a, "item", {}).get("type") == "reservation"] == [t]
    j2, j3 = _job(), _job()
    led.reserve(aid, j2, LNOW)
    assert "tenant_id" not in h.reservation(aid, j2)["item"]
    led.transfer(aid, j2, j3, "superseded", LNOW, tenant_id=t)
    assert h.reservation(aid, j3)["item"]["tenant_id"] == t


def test_reap_compares_the_lease_with_the_reap_time(item_store):
    """The job ConditionCheck is `NOT status = queued AND NOT (status = running AND lease_until > :now)` with the
    reaper's own `now`: a lease alive at the reap time keeps the use, the same lease seen later does not."""
    h, aid = _setup(item_store)
    t, j = str(uuid.uuid4()), _job()
    _led(item_store, aid).reserve(aid, j, LNOW, tenant_id=t)
    h.plant_job(t, j, "running", lease_until=LNOW + dt.timedelta(hours=1))
    _sys(item_store).reap(now=REAPED_AT)
    assert h.reservation(aid, j)["state"] == "RESERVED"
    _sys(item_store).reap(now=LNOW + dt.timedelta(hours=1))  # lease_until == now: no longer live
    assert h.reservation(aid, j)["state"] == "RELEASED"


def test_reap_without_a_tenant_uses_age_and_keep(item_store):
    """A reservation made without a tenant (no job item to check) falls back to the legacy rule: reaped by age
    unless its job is in `keep`."""
    h, aid = _setup(item_store)
    led, kept, old = _led(item_store, aid), _job(), _job()
    led.reserve(aid, kept, LNOW)
    led.reserve(aid, old, LNOW)
    _sys(item_store).reap(now=REAPED_AT, keep=[kept])
    assert h.reservation(aid, kept)["state"] == "RESERVED" and h.reservation(aid, old)["state"] == "RELEASED"


def test_consume_racing_reaper_exactly_one_wins(item_store):
    """Threads: consumes of ten stale reservations race four reapers. Every job ends CONSUMED (consume True) or
    RELEASED (consume False), the reapers' counts add up to the releases, and the counters move once per job."""
    h = ItemHooks("items", item_store)
    aid = _weaver(item_store, h)
    led = _led(item_store, aid)
    jobs = [_job() for _ in range(10)]
    for j in jobs:
        led.reserve(aid, j, LNOW)
    fns = [lambda j=j: led.consume(aid, j, REAPED_AT) for j in jobs]
    fns += [lambda: item_store.bind(SystemScope("reaper")).ledger.reap(now=REAPED_AT)] * 4
    results, errors = _race(fns)
    assert errors == [None] * 14, errors
    states = {j: h.reservation(aid, j)["state"] for j in jobs}
    for j, ok in zip(jobs, results[:10]):
        assert states[j] == ("CONSUMED" if ok else "RELEASED")
        assert len(h.usage_kinds(aid, j)) == 2
    released = list(states.values()).count("RELEASED")
    if item_store.backend == "memory":  # DynamoDB Local is shared: the reapers also clear other cases' leftovers
        assert sum(results[10:]) == released
    c = h.counters(aid, "2026-10")
    assert all((c[k]["consumed"], c[k]["reserved"]) == (10 - released, 0) for k in "EIP")


class IndexThen:
    """An ItemStore proxy that runs `fn()` right after the first index page listing job `job` was read (a write
    landing between the reaper's index read and its base-table re-read)."""

    def __init__(self, real, job, fn):
        self._real, self._job, self._fn, self.fired = real, job, fn, []

    def query(self, *a, **kw):
        page = self._real.query(*a, **kw)
        if kw.get("index") and not self.fired and any(i.get("job_id") == self._job for i in page.items):
            self.fired.append(self._fn())
        return page

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize("when", ["after_index_read", "before_transaction"])
def test_reservation_settled_mid_reap_is_not_released(item_store, when):
    """A consume that lands after the reaper found the reservation (in the index, or after its base re-read) wins:
    the reaper skips it, nothing is released or double-counted."""
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    led.reserve(aid, j, LNOW)
    consume = lambda: led.consume(aid, j, REAPED_AT)  # noqa: E731
    if when == "after_index_read":
        items = IndexThen(item_store.items, j, consume)
        fired = items.fired
    else:
        items, fired = _interpose_at(item_store, _res_key(led, aid, j), consume)
    _sys(item_store, items).reap(now=REAPED_AT)
    assert fired == [True]
    assert h.reservation(aid, j)["state"] == "CONSUMED" and h.usage_kinds(aid, j) == ["reserve", "consume"]
    c = h.counters(aid, "2026-10")
    assert all((c[k]["consumed"], c[k]["reserved"]) == (1, 0) for k in "EIP")


def test_job_requeued_mid_reap_keeps_the_use(item_store):
    """The job goes back to queued between the reaper's read and its transaction: the job ConditionCheck cancels
    the release."""
    h, aid = _setup(item_store)
    led, t, j = _led(item_store, aid), str(uuid.uuid4()), _job()
    led.reserve(aid, j, LNOW, tenant_id=t)
    h.plant_job(t, j, "done")
    items, fired = _interpose_at(item_store, _res_key(led, aid, j), lambda: h.plant_job(t, j, "queued"))
    _sys(item_store, items).reap(now=REAPED_AT)
    assert fired and h.reservation(aid, j)["state"] == "RESERVED"


def test_mark_awaiting_mid_reap_keeps_the_use(item_store):
    """mark_awaiting lands between the reaper's re-read and its transaction: the release is conditioned on the
    awaiting flag it decided on, so it cancels and the re-read applies the 7-day hold."""
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    led.reserve(aid, j, LNOW)
    items, fired = _interpose_at(item_store, _res_key(led, aid, j), lambda: led.mark_awaiting(aid, j))
    _sys(item_store, items).reap(now=REAPED_AT)
    assert fired and h.reservation(aid, j)["state"] == "RESERVED" and h.reservation(aid, j)["awaiting"]


def test_stale_index_rows_are_harmless():
    """GSIs are eventually consistent (memory engine with gsi_lag): an index row for a reservation already settled,
    or one whose reap_after moved (awaiting approval), never releases it; a reserve not yet in the index is reaped on
    a later run."""
    from remediation.store.item import ItemBackedStore
    from remediation.store.memory_items import MemoryItemStore
    store = ItemBackedStore(MemoryItemStore(gsi_lag=True), SALT)
    h, aid = _setup(store)
    led = _led(store, aid)
    settled, awaiting, late = _job(), _job(), _job()
    led.reserve(aid, settled, LNOW)
    led.reserve(aid, awaiting, LNOW)
    store.items.flush_indexes()
    led.consume(aid, settled, LNOW)
    led.mark_awaiting(aid, awaiting)
    led.reserve(aid, late, LNOW)  # not in the index yet
    assert _sys(store).reap(now=REAPED_AT) == 0
    assert h.reservation(aid, settled)["state"] == "CONSUMED" and h.reservation(aid, awaiting)["state"] == "RESERVED"
    assert h.reservation(aid, late)["state"] == "RESERVED"
    store.items.flush_indexes()
    assert _sys(store).reap(now=REAPED_AT) == 1
    assert h.reservation(aid, late)["state"] == "RELEASED"
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved) == (1, 1)


def test_reap_lost_response_after_commit_releases_once(item_store):
    h, aid = _setup(item_store)
    led, j = _led(item_store, aid), _job()
    led.reserve(aid, j, LNOW)
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        _sys(item_store).reap(now=REAPED_AT)
    _sys(item_store).reap(now=REAPED_AT)
    assert h.reservation(aid, j)["state"] == "RELEASED" and h.usage_kinds(aid, j) == ["reserve", "release"]
    c = h.counters(aid, "2026-10")
    assert all((c[k]["consumed"], c[k]["reserved"]) == (0, 0) for k in "EIP")


def test_one_contended_reservation_does_not_stop_the_reaper(item_store):
    """A reservation whose release keeps conflicting is left for the next run (Busy is per item); the others are
    still reaped."""
    h = ItemHooks("items", item_store)
    aid = _weaver(item_store, h)
    led, hot, cold = _led(item_store, aid), _job(), _job()
    led.reserve(aid, hot, LNOW)
    led.reserve(aid, cold, LNOW)
    hot_key = _res_key(led, aid, hot)

    def conflict_hot(real, actions, token):
        if any(a.key == hot_key for a in actions):
            raise TransactionConflict(["TransactionConflict"] + [None] * (len(actions) - 1))
        return real.transact(actions, token)

    assert _sys(item_store, Wrapped(item_store.items, conflict_hot)).reap(now=REAPED_AT) >= 1
    assert h.reservation(aid, hot)["state"] == "RESERVED" and h.reservation(aid, cold)["state"] == "RELEASED"


def test_reap_transaction_tokens_are_per_run(item_store):
    """The reaper's tokens never collide with release() of the same job, nor with another reaper run: two runs
    sending the identical release must not both be acknowledged (an idempotent token replay) and both count it."""
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    jobs = [_job(), _job()]
    for j in jobs:
        led.reserve(aid, j, LNOW)
    seen = []

    def spy(real, actions, token):
        seen.append((token, [a.key for a in actions]))
        return real.transact(actions, token)

    held = [_res_key(led, aid, j) for j in jobs]
    _sys(item_store, Wrapped(item_store.items, spy)).reap(now=REAPED_AT)
    mine = [tok for tok, ks in seen if held[0] in ks or held[1] in ks]
    assert len(mine) == 2 and len(set(mine)) == 2
    assert not set(mine) & {tx_token(j, op, 0) for j in jobs for op in ("release", "reap")}


def test_concurrent_requests_by_one_person_exactly_one_pending(item_store):
    """Two accounts of one person (shared email key) file at once: exactly one request is recorded, the other is
    refused with RequestPending (never Busy)."""
    from remediation.store.item.ledger import ItemLedger
    h, a = _setup(item_store)
    tag = str(uuid.uuid4())
    b = _payer(item_store, h)
    ks = {a: (f"ek-{tag}", f"ikA-{tag}"), b: (f"ek-{tag}", f"ikB-{tag}")}

    class Keyed(ItemLedger):
        def _keys(self, account_id):
            return ks[account_id]

    leds = {x: Keyed(item_store.items, PersonScope(x), SALT, item_store.clock, jitter=lambda n: 0.0) for x in (a, b)}
    results, errors = _race([lambda x=x: leds[x].request_more(x, "more") for x in (a, b)] * 3)
    assert sum(r is not None for r in results) == 1
    assert all(isinstance(e, RequestPending) for e in errors if e is not None)
    assert sum(e is not None for e in errors) == 5


def test_request_lost_response_after_commit(item_store):
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        led.request_more(aid, "more")
    with pytest.raises(RequestPending):
        led.request_more(aid, "more")
    mine = [r for r in _sys(item_store).list_requests("pending") if r["account_id"] == aid]
    assert len(mine) == 1


def test_grant_lost_response_after_commit_moves_allowance_once(item_store):
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    rid = led.request_more(aid, "more")
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        _sys(item_store).grant(rid, 2, ADMIN, LNOW)
    with pytest.raises(NoPendingRequest):
        _sys(item_store).grant(rid, 2, ADMIN, LNOW)
    assert led.status(aid, LNOW).allowance == 5
    c = h.counters(aid, "2026-10")
    assert all(c[k]["granted"] == 2 for k in "EIP")
    ek = led.keys_for(aid)[0]
    grants = [e for e in h._all("ledger", f"U#E#{ek}", "EV#") if e["kind"] == "grant"]
    assert [(g["qty"], g["reason"], g["period"]) for g in grants] == [(2, f"request {rid}", "2026-10")]
    led.request_more(aid, "and again")  # the sentinels went with the grant


def test_decline_lost_response_after_commit(item_store):
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    rid = led.request_more(aid, "more")
    _lose_next_response(item_store)
    with pytest.raises(ConnectionError):
        _sys(item_store).decline(rid, ADMIN)
    with pytest.raises(NoPendingRequest):
        _sys(item_store).decline(rid, ADMIN)
    assert led.status(aid, LNOW).allowance == 3
    led.request_more(aid, "please")


def test_grant_racing_reserve_both_land(item_store):
    """A grant for the person lands between a reserve's read and its write: the counter versions cancel the reserve,
    which re-reads and lands; the grant is counted exactly once."""
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    for _ in range(2):
        led.reserve(aid, _job(), LNOW)
    rid = led.request_more(aid, "more")
    j = _job()
    items, fired = _interpose_at(item_store, _res_key(led, aid, j), lambda: _sys(item_store).grant(rid, 1, ADMIN, LNOW))
    _item_ledger(item_store, aid, items).reserve(aid, j, LNOW)
    assert fired
    s = led.status(aid, LNOW)
    assert (s.allowance, s.reserved, s.remaining) == (4, 3, 1)
    c = h.counters(aid, "2026-10")
    assert all((c[k]["granted"], c[k]["reserved"]) == (1, 3) for k in "EIP")


def test_requests_and_decisions_are_audited(item_store):
    """request_more, grant and decline each append one audit event (actor, request id, account, quantity); no
    message text or email goes into the audit."""
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    r1 = led.request_more(aid, "secret plans for alice@example.com")
    _sys(item_store).grant(r1, 3, ADMIN, LNOW)
    r2 = led.request_more(aid, "more")
    _sys(item_store).decline(r2, ADMIN)
    from store_contract import audit_events
    evs = [e for e in audit_events(item_store)  # the DynamoDB tables are shared by the session: only this person's
           if e["action"].startswith("usage.") and (e["detail"] or {}).get("account_id") == aid]
    assert [(e["action"], e["actor"], e["resource"], e["tenant_id"], e["detail"]) for e in evs] == [
        ("usage.request", f"account:{aid}", r1, None, {"account_id": aid}),
        ("usage.grant", ADMIN, r1, None, {"account_id": aid, "granted_qty": 3}),
        ("usage.request", f"account:{aid}", r2, None, {"account_id": aid}),
        ("usage.decline", ADMIN, r2, None, {"account_id": aid, "granted_qty": 0}),
    ]
    assert "alice" not in repr(audit_events(item_store))


def test_stale_request_index_rows_are_filtered():
    """list_requests discovers through the (eventually consistent) index and re-reads each request: a request
    already decided is not listed as pending."""
    from remediation.store.item import ItemBackedStore
    from remediation.store.memory_items import MemoryItemStore
    store = ItemBackedStore(MemoryItemStore(gsi_lag=True), SALT)
    h, aid = _setup(store)
    rid = _led(store, aid).request_more(aid, "more")
    store.items.flush_indexes()
    _sys(store).grant(rid, 1, ADMIN, LNOW)
    assert _sys(store).list_requests("pending") == []
    assert _sys(store).list_requests("granted") == []  # not in the index yet: found on a later read
    store.items.flush_indexes()
    assert [r["id"] for r in _sys(store).list_requests("granted")] == [rid]


def test_plan_size_change_between_read_and_write_cancels(item_store):
    """The plan's included_uses is ConditionChecked at its read value: a reseed shrinking the plan between a reserve's
    read and its write cancels it; the re-read refuses."""
    from remediation.store.items import Put
    h, aid = _setup(item_store)
    code = f"p{uuid.uuid4().hex[:8]}"
    item_store.items.write(Put(keys.plan_key(code), {"type": "plan", "included_uses": 4, "overage_mode": "blocked"}))
    item_store.items.write(Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": code, "v": 1}))
    led = _led(item_store, aid)
    for _ in range(3):
        led.reserve(aid, _job(), LNOW)
    items, fired = _interpose_once(item_store, lambda: item_store.items.write(
        Put(keys.plan_key(code), {"type": "plan", "included_uses": 3, "overage_mode": "blocked"})))
    with pytest.raises(QuotaExhausted):
        _item_ledger(item_store, aid, items).reserve(aid, _job(), LNOW)
    assert fired and led.status(aid, LNOW).reserved == 3


def test_subscription_lapse_between_read_and_write_cancels_overage(item_store):
    """The overage path ConditionChecks the subscription (`status IN (active, trialing) AND plan_code`): a payment
    failure landing between the read and the write cancels the overage reserve; the re-read refuses."""
    h = ItemHooks("items", item_store)
    aid = _payer(item_store, h)
    h.plant_subscription(aid, "weaver", "active")
    led = _led(item_store, aid)
    for _ in range(25):
        led.reserve(aid, _job(), LNOW)
    from remediation.store.items import Put
    items, fired = _interpose_once(item_store, lambda: item_store.items.write(Put(
        keys.subscription_key(aid), {"type": "subscription", "plan_code": "weaver", "status": "past_due", "v": 9})))
    with pytest.raises(QuotaExhausted):
        _item_ledger(item_store, aid, items).reserve(aid, _job(), LNOW)
    assert fired and led.status(aid, LNOW).reserved == 25


def test_overage_is_flagged_on_reservation_and_events_and_reported_once_consumed(item_store):
    """The overage flag rides on the reservation and on its reserve and consume events; Service._consume (the PR path)
    reports exactly the overage uses to billing."""
    from types import SimpleNamespace
    from remediation.service import Service
    h = ItemHooks("items", item_store)
    aid = _payer(item_store, h)
    h.plant_subscription(aid, "weaver", "active")
    led = item_store.bind(SystemScope("worker")).ledger
    inside, over = _job(), _job()
    led.reserve(aid, inside, LNOW)
    for _ in range(24):
        led.reserve(aid, _job(), LNOW)
    led.reserve(aid, over, LNOW)
    assert h.reservation(aid, over)["item"]["overage"] is True and h.reservation(aid, inside)["item"]["overage"] is False
    reported = []
    fake = SimpleNamespace(job_account=Service.job_account, metered=True, _settler=lambda: led,
                           billing=SimpleNamespace(report_overage=lambda a, j: reported.append((a, j))))
    Service._consume(fake, {"id": inside, "account_id": aid})
    Service._consume(fake, {"id": over, "account_id": aid})
    assert reported == [(aid, over)]
    ek = led.keys_for(aid)[0]
    evs = [e for e in h._all("ledger", f"U#E#{ek}", "EV#") if e.get("job_id") == over]
    assert sorted((e["kind"], e["overage"]) for e in evs) == [("consume", True), ("reserve", True)]


def test_free_user_with_a_stray_subscription_never_overages(item_store):
    """Overage needs the person's plan to be metered: Hatchling (no account-plan item) never overages, whatever a
    subscription item says."""
    from remediation.store.items import Put
    h, aid = _setup(item_store)
    item_store.items.write(Put(keys.subscription_key(aid), {"type": "subscription", "plan_code": "weaver",
                                                            "status": "active", "v": 1}))
    led = _led(item_store, aid)
    for _ in range(3):
        led.reserve(aid, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)


def test_plan_without_overage_mode_fails_closed(item_store):
    from remediation.store.items import Put
    h, aid = _setup(item_store)
    code = f"p{uuid.uuid4().hex[:8]}"
    item_store.items.write(Put(keys.plan_key(code), {"type": "plan", "included_uses": 4}))
    item_store.items.write(Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": code, "v": 1}))
    with pytest.raises(StoreError):
        _led(item_store, aid).reserve(aid, _job(), LNOW)


@pytest.mark.parametrize("first", ["grant", "decline"])
def test_decision_racing_grant_exactly_one_wins(item_store, first):
    """Another admin decides the request between this grant's read and its write: the `status = pending` condition
    cancels the stale grant, whose re-read raises NoPendingRequest; the allowance moves at most once."""
    h, aid = _setup(item_store)
    led = _led(item_store, aid)
    rid = led.request_more(aid, "more")
    other = (lambda: _sys(item_store).grant(rid, 5, "other@admin", LNOW)) if first == "grant" else (
        lambda: _sys(item_store).decline(rid, "other@admin"))
    items, fired = _interpose_at(item_store, keys.usage_request_key(led.keys_for(aid)[0], rid), other)
    with pytest.raises(NoPendingRequest):
        _sys(item_store, items).grant(rid, 2, ADMIN, LNOW)
    assert fired
    assert led.status(aid, LNOW).allowance == (8 if first == "grant" else 3)
    c = h.counters(aid, "2026-10")
    assert all(c[k]["granted"] == (5 if first == "grant" else 0) for k in "EIP")


def test_request_racing_request_exactly_one_pending(item_store):
    """Another account of the same person files between this request's sentinel read and its write: the sentinels'
    `attribute_not_exists` cancels this one, whose re-read raises RequestPending."""
    from remediation.store.item.ledger import ItemLedger
    h, a = _setup(item_store)
    b = _payer(item_store, h)
    tag = str(uuid.uuid4())
    ks = {a: (f"ekA-{tag}", f"ik-{tag}"), b: (f"ekB-{tag}", f"ik-{tag}")}  # shared identity key

    class Keyed(ItemLedger):
        def _keys(self, account_id):
            return ks[account_id]

    def led(x, items=None):
        return Keyed(items or item_store.items, PersonScope(x), SALT, item_store.clock, jitter=lambda n: 0.0)

    items, fired = _interpose_once(item_store, lambda: led(b).request_more(b, "first"))
    with pytest.raises(RequestPending):
        led(a, items).request_more(a, "second")
    assert fired
    mine = [r for r in _sys(item_store).list_requests("pending") if r["account_id"] in (a, b)]
    assert [r["account_id"] for r in mine] == [b]
