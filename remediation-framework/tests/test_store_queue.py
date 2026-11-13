"""JobQueue and ApprovalRepo on items (spec 2.2): the shared contract (store_contract.QUEUE_CASES) over Postgres (the
legacy Queue behind the port), the in-memory item engine and DynamoDB Local, plus the item-only mechanics: lease
conditions, the running counter and its reconcile, claims that re-verify a stale queue index on the base item,
lost responses and crashed claimers, and the job-stored allowance keys settles use (Ruling 23)."""
import pytest

from store_contract import QUEUE_CASES, run_queue_contract, store_backend  # noqa: F401  (store_backend is a fixture)


@pytest.mark.parametrize("name", sorted(QUEUE_CASES))
def test_queue_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    QUEUE_CASES[name](store, hooks)


def test_run_queue_contract_runs_every_case(store_backend):  # noqa: F811
    run_queue_contract(*store_backend)


# Item backends only -------------------------------------------------------------------------------------------------
import datetime as dt  # noqa: E402
import json  # noqa: E402
import uuid  # noqa: E402

from remediation.metering.ledger import QuotaExhausted  # noqa: E402
from remediation.store import keys  # noqa: E402
from remediation.store.item.accounts import iso  # noqa: E402
from remediation.store.item.ledger import ItemLedger  # noqa: E402
from remediation.store.items import Add, Update  # noqa: E402
from remediation.store.scopes import SystemScope, TenantScope  # noqa: E402
from remediation.accounts.store import Forbidden  # noqa: E402
from store_contract import SALT, Acc, ItemHooks, _key, _qorg  # noqa: E402

UTC = dt.timezone.utc


class Clock:
    """A settable clock (starts at the real time, so the ledger's future guard is satisfied)."""

    def __init__(self):
        self.now = dt.datetime.now(UTC).replace(microsecond=0)

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += dt.timedelta(**kw)


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_env(request):
    """(store, hooks, clock) over a FRESH item store (memory, or a new DynamoDB Local table set), so claim() and the
    reapers see only this test's jobs."""
    from remediation.store.factory import open_store
    clock = Clock()
    if request.param == "memory":
        store = open_store("memory", salt=SALT, clock=clock)
        yield store, ItemHooks("memory", store), clock
        return
    local = request.getfixturevalue("dynamodb_local")
    env = local.new_env()
    store = open_store("dynamodb", client=local.client, env=env, salt=SALT, clock=clock)
    yield store, ItemHooks("dynamodb", store), clock
    local.drop_env(env)


def _lose_next_response(items):
    """The next transaction commits, then its response is lost (the caller sees an error)."""
    lost = ConnectionError("response lost after commit")
    if hasattr(items, "fail_next"):
        items.fail_next("transact", lost, after=True)
        return
    real = items.transact

    def transact(actions, token=None):
        items.transact = real
        real(actions, token)
        raise lost

    items.transact = transact


def _q(store, t, aid=None):
    return store.bind(TenantScope(t, aid)).jobs


def _sys(store):
    return store.bind(SystemScope("worker")).jobs


def _raw_job(store, t, j):
    return store.items.get(keys.job_key(t, str(j)))


def test_reconcile_detects_drift(item_env):
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    a, _ = q.enqueue(t, p, _key())
    b, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, a, "w")
    assert q.reconcile_running(t) == (1, 1)
    q.claim_specific(t, b, "w")
    q.complete(t, b, "w", "verified", {})
    assert q.reconcile_running(t) == (1, 1)
    store.items.write(Update(keys.tenant_meta_key(t), [Add("running", 2)]))  # a bug that lost two decrements
    assert q.reconcile_running(t) == (3, 1)
    assert _sys(store).reconcile_running(t) == (3, 1)


def test_job_carries_allowance_keys_captured_at_enqueue(item_env):
    """Ruling 23: the job item stores the person's email and identity keys as they were at enqueue."""
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    ek, ik = store.bind(SystemScope("probe")).ledger.keys_for(owner)
    j, _ = _q(store, t, owner).enqueue(t, p, _key(), account_id=owner)
    raw = _raw_job(store, t, j)
    assert (raw["email_key"], raw["identity_key"], raw["account_id"]) == (ek, ik, owner)
    got = _q(store, t).get(t, j)
    assert (got["email_key"], got["identity_key"]) == (ek, ik)
    r = h.job_reservation(owner, t, j)["item"]
    assert (r["ek"], r["ik"], r["tenant_id"]) == (ek, ik, t)
    plain, _ = _q(store, t).enqueue(t, p, _key())  # unmetered job: no person, no keys
    assert not {"email_key", "identity_key", "account_id"} & set(_raw_job(store, t, plain))


def test_settles_use_the_job_keys_never_the_live_profile(item_env, monkeypatch):
    """Ruling 23 gate: enqueue, delete the owning account mid-run, then consume / release / mark_awaiting /
    is_overage settle through the email key stored on the job. keys_for is never consulted (it would fail: the
    profile is scrubbed)."""
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    j1, j2, j3 = (str(q.enqueue(t, p, _key(), account_id=owner)[0]) for _ in range(3))
    Acc(store).delete_account(owner)

    def no_live_lookup(self, aid):
        raise AssertionError("settle consulted the live profile")

    monkeypatch.setattr(ItemLedger, "_keys", no_live_lookup)
    led = store.bind(SystemScope("worker")).ledger
    job = {j: _q(store, t).get(t, j) for j in (j1, j2, j3)}
    assert led.consume(owner, j1, email_key=job[j1]["email_key"]) is True
    assert led.is_overage(owner, j1, email_key=job[j1]["email_key"]) is False
    led.release(owner, j2, "dead", email_key=job[j2]["email_key"])
    led.mark_awaiting(owner, j3, email_key=job[j3]["email_key"])
    assert [h.job_reservation(owner, t, j)["state"] for j in (j1, j2, j3)] == ["CONSUMED", "RELEASED", "RESERVED"]
    assert h.job_reservation(owner, t, j3)["awaiting"] is True
    # replays stay idempotent on the stored keys
    assert led.consume(owner, j1, email_key=job[j1]["email_key"]) is True
    led.release(owner, j2, "dead", email_key=job[j2]["email_key"])
    assert h.job_reservation(owner, t, j2)["reason"] == "dead"


def test_settle_without_a_job_key_after_deletion_fails_closed(item_env):
    """Defensive (Ruling 23, gate 4): with the job keys a settle cannot miss; without them (a malformed or legacy job
    item) a deleted account's settle raises LookupError and changes nothing, instead of acting on recomputed keys.
    A key that is not the person's finds nothing of theirs."""
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    j = str(_q(store, t, owner).enqueue(t, p, _key(), account_id=owner)[0])
    stranger = Acc(store).sign_in("github", "9" * 12, f"s-{uuid.uuid4().hex[:8]}@example.com", True, "S").id
    stranger_ek = store.bind(SystemScope("probe")).ledger.keys_for(stranger)[0]
    Acc(store).delete_account(owner)
    led = store.bind(SystemScope("worker")).ledger
    for settle in (lambda: led.consume(owner, j), lambda: led.release(owner, j, "dead"),
                   lambda: led.mark_awaiting(owner, j), lambda: led.is_overage(owner, j)):
        with pytest.raises(LookupError):
            settle()
    with pytest.raises(LookupError):  # NoReservation: the stranger's key holds no reservation of this job
        led.consume(owner, j, email_key=stranger_ek)
    led.release(owner, j, "dead", email_key=stranger_ek)  # no-op
    r = h.job_reservation(owner, t, j)
    assert (r["state"], r["awaiting"]) == ("RESERVED", False)


class RecordingLedger:
    """Wraps the queue's ledger and records every call with its keyword arguments."""

    def __init__(self, real):
        self._real, self.calls = real, []

    def __getattr__(self, name):
        fn = getattr(self._real, name)
        if not callable(fn):
            return fn

        def call(*a, **kw):
            self.calls.append((name, a, kw))
            return fn(*a, **kw)

        return call


def test_every_ledger_call_of_the_queue_names_the_tenant(item_env):
    """Ruling 25/27 gate: the ledger falls back to age-only reaping for a reservation without a tenant, so every call
    the queue makes passes tenant_id explicitly (and the reservation records it)."""
    store, h, clock = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    rec = RecordingLedger(q._ledger)
    q._ledger = rec
    j, _ = q.enqueue(t, p, _key(), account_id=owner)
    q.enqueue(t, p, _key())
    got = q.claim_specific(t, j, "w")
    q.heartbeat(t, j, "w")
    q.fail(t, j, "w", "boom")
    q.find(t, "x")
    q.get(t, j)
    assert got is not None and rec.calls, "the queue made no ledger call"
    for name, args, kw in rec.calls:
        if name in ("reserve", "reserve_ops", "transfer", "consume", "release", "mark_awaiting", "is_overage"):
            assert kw.get("tenant_id") == t, (name, kw)
    assert [c[0] for c in rec.calls].count("reserve_ops") == 1
    assert h.job_reservation(owner, t, str(j))["item"]["tenant_id"] == t
    # what the tenant buys: a reservation older than any age is still kept while its job is queued
    reaper = store.bind(SystemScope("reaper")).ledger
    assert reaper.reap(now=clock(), max_age=dt.timedelta(0), hold_age=dt.timedelta(0)) == 0
    assert h.job_reservation(owner, t, str(j))["state"] == "RESERVED"


def test_lease_until_is_an_iso_string_the_reaper_compares(item_env):
    """Ruling 25 gate: lease_until is written with iso() (the reaper's job ConditionCheck compares strings), and the
    ledger reaper keeps a reservation while the lease is live, then releases it once the lease has run out."""
    store, h, clock = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    j, _ = q.enqueue(t, p, _key(), account_id=owner)
    t0 = clock()
    got = q.claim_specific(t, j, "w", lease_seconds=300)
    raw = _raw_job(store, t, j)
    assert raw["lease_until"] == iso(t0 + dt.timedelta(seconds=300)) and isinstance(raw["lease_until"], str)
    assert raw["GSI3SK"] == f"{raw['lease_until']}#{j}" and raw["GSI3PK"].startswith("LEASE#")
    assert got["locked_until"] == t0 + dt.timedelta(seconds=300)
    reaper = store.bind(SystemScope("reaper")).ledger
    clock.advance(seconds=299)  # lease still live
    assert reaper.reap(now=clock(), max_age=dt.timedelta(0)) == 0
    assert h.job_reservation(owner, t, str(j))["state"] == "RESERVED"
    clock.advance(seconds=2)  # lease ran out (worker crashed, nobody requeued it yet)
    assert reaper.reap(now=clock(), max_age=dt.timedelta(0)) == 1
    assert h.job_reservation(owner, t, str(j))["state"] == "RELEASED"
    # a heartbeat moves the lease with the same format
    k, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, k, "w", lease_seconds=60)
    clock.advance(seconds=30)
    assert q.heartbeat(t, k, "w", lease_seconds=60) is True
    assert _raw_job(store, t, k)["lease_until"] == iso(clock() + dt.timedelta(seconds=60))


def test_claim_reverifies_a_stale_queue_index():
    """The Q# index is eventually consistent: claim acts only through the base item. Not yet indexed -> nothing to
    claim; still indexed after a claim -> not claimed twice; indexed with an old run_after after a retry -> not
    claimed before its time."""
    from remediation.store.factory import open_store
    from remediation.store.memory_items import MemoryItemStore
    items = MemoryItemStore(gsi_lag=True)
    store = open_store("memory", salt=SALT, items=items)
    h = ItemHooks("memory", store)
    t, _, p = _qorg(store, h)
    j, _ = _q(store, t).enqueue(t, p, _key())
    assert _sys(store).claim("w1") is None  # not in the index yet
    items.flush_indexes()
    first = _sys(store).claim("w1")
    assert first is not None and str(first["id"]) == str(j)
    assert _sys(store).claim("w2") is None  # the stale index still lists it as queued
    assert h.running(t) == 1 and _raw_job(store, t, j)["lease_owner"] == "w1"
    assert _q(store, t).fail(t, j, "w1", "boom") == "retry"  # queued again, run_after in the future
    assert _sys(store).claim("w2") is None  # stale row says due; the base item says not yet
    items.flush_indexes()
    assert _sys(store).claim("w2") is None
    h.make_due(t, str(j))
    items.flush_indexes()
    again = _sys(store).claim("w2")
    assert again is not None and int(again["attempts"]) == 2 and h.running(t) == 1


def test_crashed_claimer_lease_expires_and_another_takes_over(item_env):
    """A claimer whose claim committed but who never heard back (crashed) holds a lease nobody renews: once it runs
    out the lease reaper requeues the job and another claimer takes it; the crashed one can no longer act on it."""
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    _lose_next_response(store.items)
    with pytest.raises(ConnectionError):
        _sys(store).claim("w1", 300)
    assert (q.get(t, j)["status"], q.get(t, j)["locked_by"]) == ("running", "w1")
    assert _sys(store).claim("w2", 300) is None
    assert _sys(store).reap() == 0  # lease still live
    clock.advance(seconds=301)
    assert _sys(store).reap() == 1
    job = q.get(t, j)
    assert job["status"] == "queued" and job["error"].endswith("[lease expired]")
    assert h.running(t) == 0
    took = _sys(store).claim("w2", 300)
    assert took is not None and str(took["id"]) == str(j) and int(took["attempts"]) == 2
    assert q.heartbeat(t, j, "w1") is False and q.complete(t, j, "w1", "verified", {}) is False
    assert q.complete(t, j, "w2", "verified", {}) is True
    assert h.running(t) == 0 and q.reconcile_running(t) == (0, 0)


def test_heartbeat_between_reaper_read_and_write_keeps_the_job(item_env):
    """The lease reaper's Tx is conditioned on the lease it read: a heartbeat landing in between wins."""
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j, "w1", lease_seconds=10)
    clock.advance(seconds=11)
    real = store.items.transact
    fired = []

    def heartbeat_first(actions, token=None):
        if not fired:
            fired.append(1)
            clock.advance(seconds=0)
            assert q.heartbeat(t, j, "w1", lease_seconds=300) is True
        return real(actions, token)

    store.items.transact = heartbeat_first
    try:
        assert _sys(store).reap() == 0
    finally:
        store.items.transact = real
    job = q.get(t, j)
    assert (job["status"], job["locked_by"], job["error"]) == ("running", "w1", None)
    assert h.running(t) == 1


def test_complete_racing_reaper_exactly_one_wins(item_env):
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j, "w1", lease_seconds=10)
    clock.advance(seconds=11)
    real = store.items.transact
    fired = []

    def complete_first(actions, token=None):
        if not fired:  # the worker's complete lands between the reaper's read and its transaction
            store.items.transact = real
            fired.append(q.complete(t, j, "w1", "verified", {}))
        return real(actions, token)

    store.items.transact = complete_first
    try:
        reaped = _sys(store).reap()
    finally:
        store.items.transact = real
    assert fired == [True] and reaped == 0
    assert q.get(t, j)["status"] == "done" and h.running(t) == 0


def test_enqueue_lost_response_after_commit_is_idempotent(item_env):
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    k = _key()
    _lose_next_response(store.items)
    with pytest.raises(ConnectionError):
        q.enqueue(t, p, k, account_id=owner)
    j, created = q.enqueue(t, p, k, account_id=owner)
    assert created is False and str(q.find(t, k)) == str(j)
    assert h.reservation_states(owner) == ["RESERVED"]
    period = dt.datetime.now(UTC).strftime("%Y-%m")
    assert {c["reserved"] for c in h.counters(owner, period).values()} == {1}


def test_concurrent_enqueues_of_one_key_make_one_job_and_one_reservation(item_env):
    from store_contract import _race
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    k = _key()
    results, errors = _race([lambda: q.enqueue(t, p, k, account_id=owner) for _ in range(5)])
    assert errors == [None] * 5
    assert len({str(r[0]) for r in results}) == 1 and sum(r[1] for r in results) == 1
    assert h.reservation_states(owner) == ["RESERVED"]


def test_enqueue_at_the_allowance_writes_nothing(item_env):
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    for _ in range(3):
        q.enqueue(t, p, _key(), account_id=owner)
    before = store.items.query("main", keys.tenant_partition(t), sk_prefix="JOB#").count
    k = _key()
    with pytest.raises(QuotaExhausted):
        q.enqueue(t, p, k, account_id=owner)
    assert store.items.query("main", keys.tenant_partition(t), sk_prefix="JOB#").count == before
    assert store.items.get(keys.job_idempotency_key(t, k)) is None


def test_approval_needs_a_job_of_the_tenant(item_env):
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    ap = store.bind(TenantScope(t, owner)).approvals
    with pytest.raises(LookupError):
        ap.insert(t, str(uuid.uuid4()), "open_pr", "pipeline")
    j, _ = _q(store, t).enqueue(t, p, _key())
    with pytest.raises(ValueError):
        ap.insert(t, j, "self_destruct", "pipeline")
    assert ap.insert(t, j, "open_pr", "pipeline") is True
    with pytest.raises(ValueError):
        ap.decide(t, j, "open_pr", "maybe", owner, "")


class _Interpose:
    """Run `fn` once, right before the next transaction (i.e. between a caller's strongly consistent read and its
    conditional write); `fn` itself runs against the real store."""

    def __init__(self, store, fn):
        self.store, self.fn, self.real = store, fn, store.items.transact

    def __enter__(self):
        def transact(actions, token=None):
            self.store.items.transact = self.real
            self.fn()
            return self.real(actions, token)

        self.store.items.transact = transact
        return self

    def __exit__(self, *exc):
        self.store.items.transact = self.real


def test_claim_racing_claim_of_the_same_job_exactly_one_wins(item_env):
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    other = []
    with _Interpose(store, lambda: other.append(q.claim_specific(t, j, "w2"))):
        mine = q.claim_specific(t, j, "w1")
    assert other[0] is not None and mine is None
    assert q.get(t, j)["locked_by"] == "w2" and int(q.get(t, j)["attempts"]) == 1 and h.running(t) == 1


def test_claim_racing_claims_that_fill_the_tenant_is_refused(item_env):
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    a, b, c = (q.enqueue(t, p, _key())[0] for _ in range(3))
    with _Interpose(store, lambda: (q.claim_specific(t, b, "w2"), q.claim_specific(t, c, "w3"))):
        assert q.claim_specific(t, a, "w1") is None  # read running 0 < 2; two claims landed before the write
    assert q.get(t, a)["status"] == "queued" and h.running(t) == 2 and q.reconcile_running(t) == (2, 2)


def test_complete_after_the_lease_moved_on_returns_false(item_env):
    """The stale holder read its own lease, then the reaper requeued the job and w2 claimed it: complete and fail
    of the stale holder must not land."""
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j, "w1", lease_seconds=10)
    clock.advance(seconds=11)

    def takeover():
        assert _sys(store).reap() == 1
        assert q.claim_specific(t, j, "w2", lease_seconds=300) is not None

    with _Interpose(store, takeover):
        assert q.complete(t, j, "w1", "verified", {}) is False
    assert (q.get(t, j)["status"], int(q.get(t, j)["attempts"])) == ("running", 2) and h.running(t) == 1
    clock.advance(seconds=1)
    j2, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j2, "w9", lease_seconds=10)
    clock.advance(seconds=11)

    def takeover2():
        assert _sys(store).reap() == 1
        assert q.claim_specific(t, j2, "w2", lease_seconds=300) is not None

    with _Interpose(store, takeover2):
        assert q.fail(t, j2, "w9", "boom") is None
    assert q.get(t, j2)["status"] == "running" and q.reconcile_running(t) == (2, 2)


def test_org_frozen_between_read_and_write_refuses_enqueue(item_env):
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    k = _key()
    with _Interpose(store, lambda: Acc(store).delete_account(owner)):
        with pytest.raises(Forbidden):
            _q(store, t).enqueue(t, p, k)
    assert _q(store, t).find(t, k) is None


def test_reaper_and_job_ids_with_hash_are_refused(item_env):
    from remediation.store.errors import ScopeViolation
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    for bad in ("x#JOB#y", ""):
        with pytest.raises(ScopeViolation):
            q.get(t, bad)
        with pytest.raises(ScopeViolation):
            q.enqueue(t, p, _key(), job_id=bad or "#")


def test_enqueue_racing_enqueue_of_the_same_key_one_job_one_reservation(item_env):
    """Both read "no job under this key"; the second one's write lands first: the first must not create a second
    job (its whole transaction, reservation included, cancels on the sentinel) and returns the winner's job."""
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    q = _q(store, t, owner)
    k, other = _key(), []
    with _Interpose(store, lambda: other.append(q.enqueue(t, p, k, account_id=owner))):
        mine = q.enqueue(t, p, k, account_id=owner)
    assert other[0][1] is True and mine == (other[0][0], False)
    assert store.items.query("main", keys.tenant_partition(t), sk_prefix="JOB#").count == 1
    assert h.reservation_states(owner) == ["RESERVED"]
    # unmetered: no counter moves, so the sentinel's condition alone keeps it to one job
    k, other = _key(), []
    with _Interpose(store, lambda: other.append(q.enqueue(t, p, k))):
        mine = q.enqueue(t, p, k)
    assert other[0][1] is True and mine == (other[0][0], False)
    assert store.items.query("main", keys.tenant_partition(t), sk_prefix="JOB#").count == 2


# Fix round 1 ---------------------------------------------------------------------------------------------------------
def test_oversized_result_dead_letters_the_job_and_never_loops(item_env):
    """A result too large for the job item (no blob store yet, Task 34) must not leave the job running for the
    worker's fail() to retry (a re-run could open a second PR): complete moves it to the terminal `dead` state in one
    transaction and raises OversizedResult; nothing claims, retries or reaps it afterwards."""
    from remediation.store.item.jobs import MAX_RESULT_BYTES, OversizedResult
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j, "w1", lease_seconds=10)
    real, calls = store.items.transact, []

    def counting(actions, token=None):
        calls.append(token)
        return real(actions, token)

    store.items.transact = counting
    try:
        with pytest.raises(OversizedResult) as ei:
            q.complete(t, j, "w1", "verified", {"outcome": "verified", "log": "x" * (MAX_RESULT_BYTES + 1)})
    finally:
        store.items.transact = real
    assert len(calls) == 1 and ei.value.size > MAX_RESULT_BYTES
    job = q.get(t, j)
    assert (job["status"], job["outcome"], job["locked_by"]) == ("dead", "verified", None)
    assert "too large" in job["error"] and job["result"]["result_truncated"] is True
    assert q.fail(t, j, "w1", "OversizedResult") is None  # the worker's except-path: a no-op, not a retry
    assert q.claim_specific(t, j, "w2") is None and _sys(store).claim("w2") is None
    clock.advance(seconds=60)
    assert _sys(store).reap() == 0
    assert q.get(t, j)["status"] == "dead" and q.reconcile_running(t) == (0, 0)


# Task 34: large results in the blob store ----------------------------------------------------------------------------
def _blob_q(store, t, blobs):
    from remediation.store.item.jobs import ItemJobQueue
    return ItemJobQueue(store.items, TenantScope(t), store.clock, blobs)


def _running(store, h, blobs):
    from remediation.store.blobs import MemoryBlobStore
    t, _, p = _qorg(store, h)
    blobs = blobs if blobs is not None else MemoryBlobStore("b")
    q = _blob_q(store, t, blobs)
    j, _ = q.enqueue(t, p, _key())
    q.claim_specific(t, j, "w1")
    return t, j, q, blobs


def _big():
    from remediation.store.item.jobs import MAX_RESULT_BYTES
    return {"outcome": "verified", "log": "x" * (MAX_RESULT_BYTES + 1)}


def test_small_result_stays_inline_with_no_blob(item_env):
    """At or under MAX_RESULT_BYTES nothing changes: the full result is on the item, no blob, no ref."""
    from remediation.store.item.jobs import MAX_RESULT_BYTES
    store, h, _ = item_env
    t, j, q, blobs = _running(store, h, None)
    pad = MAX_RESULT_BYTES - len(json.dumps({"log": ""}))
    at_limit = {"log": "x" * pad}
    assert len(json.dumps(at_limit).encode()) == MAX_RESULT_BYTES
    assert q.complete(t, j, "w1", "verified", at_limit) is True
    job = q.get(t, j)
    assert (job["status"], job["result"], job["result_ref"]) == ("done", at_limit, None)
    assert blobs._objects == {} and "result_ref" not in _raw_job(store, t, j)


def test_large_result_goes_to_the_blob_and_get_resolves_it(item_env):
    """Over the cap: the full JSON is in the blob at the evidence key, the item holds the ref and a small stub, and
    get() returns the full result transparently."""
    store, h, _ = item_env
    t, j, q, blobs = _running(store, h, None)
    big = _big()
    assert q.complete(t, j, "w1", "verified", big) is True
    raw = _raw_job(store, t, j)
    assert raw["status"] == "done" and raw["result_ref"] == f"s3://b/{t}/{j}/1.json"   # per-attempt key
    stub = json.loads(raw["result_summary"])
    assert stub == {"outcome": "verified", "result_truncated": True, "result_bytes": len(json.dumps(big).encode())}
    assert json.loads(blobs.get(raw["result_ref"], tenant_id=t)) == big
    job = q.get(t, j)
    assert job["result"] == big and job["result_ref"] == raw["result_ref"]
    # without a blob store the reader still gets the stub and the ref (no error)
    plain = _q(store, t).get(t, j)
    assert plain["result"]["result_truncated"] is True and plain["result_ref"] == raw["result_ref"]
    # a listing never reads blobs: it shows the stub
    assert [x["result"] for x in q.list(t) if x["id"] == j] in ([], [stub])


def test_lost_lease_writes_no_blob(item_env):
    """A worker that no longer holds the job must not write (and so overwrite) the job's blob."""
    store, h, _ = item_env
    t, j, q, blobs = _running(store, h, None)
    assert q.complete(t, j, "w2", "verified", _big()) is False
    assert blobs._objects == {} and q.get(t, j)["status"] == "running"


def test_failed_blob_write_dead_letters_the_job(item_env):
    """The blob put raising must not leave the job running for fail() to retry (a re-run could open a second PR): the
    job goes to the terminal `dead` state as when there is no blob store at all."""
    from remediation.store.blobs import MemoryBlobStore
    from remediation.store.item.jobs import OversizedResult

    class Down(MemoryBlobStore):
        def put(self, *a, **kw):
            raise ConnectionError("s3 unreachable")

    store, h, _ = item_env
    t, j, q, _ = _running(store, h, Down("b"))
    with pytest.raises(OversizedResult):
        q.complete(t, j, "w1", "verified", _big())
    job = _q(store, t).get(t, j)
    assert job["status"] == "dead" and "too large" in job["error"] and "ConnectionError" in job["error"]
    assert job["result_ref"] is None and q.fail(t, j, "w1", "x") is None and q.reconcile_running(t) == (0, 0)


def test_open_store_threads_the_blob_store_to_the_queue():
    from remediation.store.blobs import MemoryBlobStore
    from remediation.store.factory import open_store
    blobs = MemoryBlobStore("b")
    store = open_store("memory", salt=SALT, blobs=blobs)
    assert store.bind(TenantScope("t")).jobs.blobs is blobs
    assert open_store("memory", salt=SALT).bind(TenantScope("t")).jobs.blobs is None


def test_claim_after_an_aba_requeue_reports_the_stored_attempts(item_env):
    """Between w1's read (attempts 0) and its write, w2 claims the job, its lease runs out and the reaper requeues
    it (queued again, attempts 1). w1's claim must not land on the read it made: it re-reads and claims attempt 2,
    and what it returns matches what is stored."""
    store, h, clock = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())

    def aba():
        assert q.claim_specific(t, j, "w2", lease_seconds=1) is not None
        clock.advance(seconds=2)
        assert _sys(store).reap() == 1

    with _Interpose(store, aba):
        got = q.claim_specific(t, j, "w1", lease_seconds=300)
    stored = q.get(t, j)
    assert got is not None and int(got["attempts"]) == int(stored["attempts"]) == 2
    assert stored["locked_by"] == "w1" and h.running(t) == 1


def test_job_events_from_two_processes_do_not_collide(item_env, monkeypatch):
    """Two processes (each with its own sequence counter) emit for one job at the same instant: both are kept."""
    import itertools
    from remediation.store.item import jobs as jobs_mod
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    monkeypatch.setattr(jobs_mod, "_event_seq", itertools.count(7))
    q.event(t, j, "a", "from process A")
    monkeypatch.setattr(jobs_mod, "_event_seq", itertools.count(7))  # process B: same counter value, same clock
    q.event(t, j, "b", "from process B")
    assert sorted(e["stage"] for e in q.events(t, j)) == ["a", "b"]


def test_reused_job_id_is_a_clear_error_not_busy(item_env):
    from remediation.store.item.jobs import JobIdInUse
    store, h, _ = item_env
    t, _, p = _qorg(store, h)
    q = _q(store, t)
    j, _ = q.enqueue(t, p, _key())
    k = _key()
    with pytest.raises(JobIdInUse):
        q.enqueue(t, p, k, job_id=j)
    assert q.find(t, k) is None
    assert q.enqueue(t, p, k)[1] is True  # the key itself is still free


def test_approval_insert_retries_contention_with_backoff_and_tokens(item_env, monkeypatch):
    from remediation.store.errors import TransactionConflict
    from remediation.store.item import jobs as jobs_mod
    from remediation.store.item.ledger import tx_token
    store, h, _ = item_env
    t, owner, p = _qorg(store, h)
    j, _ = _q(store, t).enqueue(t, p, _key())
    sleeps, tokens, real = [], [], store.items.transact
    monkeypatch.setattr(jobs_mod.time, "sleep", lambda s: sleeps.append(s))

    def contended(actions, token=None):
        tokens.append(token)
        if len(tokens) <= 2:
            raise TransactionConflict(["TransactionConflict", None])
        return real(actions, token)

    store.items.transact = contended
    try:
        assert store.bind(TenantScope(t, owner)).approvals.insert(t, j, "open_pr", "pipeline") is True
    finally:
        store.items.transact = real
    assert tokens == [tx_token(str(j), "approval:open_pr", n) for n in range(3)] and len(sleeps) == 2
