"""UsageLedger on items (spec 2.1): the shared contract (store_contract.LEDGER_CASES) over Postgres (the legacy Ledger
behind the port), the in-memory item engine and DynamoDB Local, plus the item-only mechanics: version-conditioned
transactions, the retry budget, deterministic transaction tokens, lost responses and the reservation layout the
reaper (Task 31) will rely on. Replaces test_usage_sql.py for item backends (that file stays until Task 67)."""
import datetime as dt
import uuid

import pytest

from remediation.metering.ledger import JobAlreadySettled, QuotaExhausted
from remediation.store import keys
from remediation.store.errors import Busy, IdempotentParameterMismatch, StoreError, TransactionConflict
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
    item_store.items.write(Put(keys.plan_key("weaverx"), {"type": "plan", "code": "weaverx", "included_uses": 5}))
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
    assert h.reservation(aid, j) is None and len(ops) == 6  # reservation, 3 counters, plan check, event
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
