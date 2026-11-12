"""PlanRepo and BillingRepo on items (spec 2.3, 2.4): the shared contract (store_contract.BILLING_CASES) over Postgres
(the migration 0007/0008 functions behind the port), the in-memory item engine and DynamoDB Local, plus the item-only
mechanics: the byte-ordered `order_key`, the subscription and account-plan version conditions, the expiry sweep's
re-check against a reactivation committed between its index query and its transaction, the plan-expiry index, the inbox
TTL, seed versioning, the ledger's overage check against a subscription moved to another plan, and `seed-plans`."""
import datetime as dt
import uuid

import pytest

from store_contract import BILLING_CASES, run_billing_contract, store_backend  # noqa: F401  (store_backend is a fixture)


@pytest.mark.parametrize("name", sorted(BILLING_CASES))
def test_billing_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    BILLING_CASES[name](store, hooks)


def test_run_billing_contract_runs_every_case(store_backend):  # noqa: F811
    run_billing_contract(*store_backend)


# Item backends only -------------------------------------------------------------------------------------------------
from remediation.metering.ledger import QuotaExhausted  # noqa: E402
from remediation.store import keys  # noqa: E402
from remediation.store.item import ItemBackedStore  # noqa: E402
from remediation.store.item.billing import PLANS, ItemBillingRepo, order_key  # noqa: E402
from remediation.store.item.ledger import ItemLedger  # noqa: E402
from remediation.store.items import Put  # noqa: E402
from remediation.store.scopes import PersonScope, SystemScope  # noqa: E402
from store_contract import (  # noqa: E402
    BPROV,
    BT0,
    PERIOD,
    SALT,
    ItemHooks,
    _deliver,
    _effective,
    _eid,
    _payer_acct,
    _plan_of,
)

UTC = dt.timezone.utc


class Interposed:
    """An ItemStore that runs `before()` once, just before the first transaction of the wrapped repository: the moment
    between its strongly consistent read and its conditional write."""

    def __init__(self, items, before):
        self._items, self._before = items, before

    def __getattr__(self, name):
        return getattr(self._items, name)

    def transact(self, actions, token=None):
        if self._before is not None:
            before, self._before = self._before, None
            before()
        return self._items.transact(actions, token)


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_env(request):
    """(store, hooks) over a FRESH item store (memory, or a new DynamoDB Local table set), plans seeded."""
    from remediation.store.factory import open_store
    if request.param == "memory":
        store = open_store("memory", salt=SALT)
        hooks = ItemHooks("memory", store)
        hooks.seed_plans()
        yield store, hooks
        return
    local = request.getfixturevalue("dynamodb_local")
    env = local.new_env()
    store = open_store("dynamodb", client=local.client, env=env, salt=SALT)
    hooks = ItemHooks("dynamodb", store)
    hooks.seed_plans()
    yield store, hooks
    local.drop_env(env)


def _billing(store, items=None):
    return ItemBillingRepo(items or store.items, SystemScope("billing"), store.clock)


# order_key ------------------------------------------------------------------------------------------------------------
def test_order_key_is_fixed_width_utc_microseconds():
    a = order_key(dt.datetime(2026, 11, 10, 12, 0, 0, 5, tzinfo=UTC), "evt_1")
    b = order_key(dt.datetime(2026, 11, 10, 17, 30, 0, 5, tzinfo=dt.timezone(dt.timedelta(hours=5, minutes=30))), "evt_1")
    assert a == b  # one instant, two offsets: one key
    stamp, eid = a.split("#", 1)
    assert eid == "evt_1" and stamp.isdigit() and len(stamp) == 20
    assert int(stamp) == int(dt.datetime(2026, 11, 10, 12, 0, 0, 5, tzinfo=UTC).timestamp()) * 1_000_000 + 5
    early = order_key(dt.datetime(2001, 1, 1, tzinfo=UTC), "z")
    assert early < a  # fixed width: an earlier time is always the smaller string
    for bad in ((BT0.replace(tzinfo=None), "e"), (BT0, ""), (dt.datetime(1969, 12, 31, tzinfo=UTC), "e")):
        with pytest.raises(ValueError):
            order_key(*bad)


def test_equal_timestamp_orders_by_event_id_bytes(item_env):
    """Byte order, not a collation: 'evt_B' (0x42) sorts before 'evt_a' (0x61)."""
    store, h = item_env
    aid, u = _payer_acct(store), uuid.uuid4().hex
    assert order_key(BT0, "evt_B") < order_key(BT0, "evt_a")
    assert _deliver(store, aid, f"evt_B{u}", BT0, "canceled") == "applied"
    assert _deliver(store, aid, f"evt_a{u}", BT0, "active", period_end=BT0 + PERIOD) == "applied"
    assert _deliver(store, aid, f"evt_A{u}", BT0, "canceled") == "stale"
    assert h.subscription(aid)["status"] == "active"
    assert store.items.get(keys.subscription_key(aid))["order_key"] == order_key(BT0, f"evt_a{u}")


# version conditions ---------------------------------------------------------------------------------------------------
def test_concurrent_event_forces_reread_of_grace(item_env):
    """Two payment failures race: B (older) commits between A's read and A's write. A's write is conditioned on the
    subscription version it read, so it re-reads and carries B's grace instead of starting its own (later) one."""
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    t_b, t_a = BT0 + dt.timedelta(days=1), BT0 + dt.timedelta(days=2)
    eid_a, eid_b = _eid("fa"), _eid("fb")
    b = _billing(store)
    b.record_event(BPROV, eid_a, {}, t_a)
    b.record_event(BPROV, eid_b, {}, t_b)
    racer = _billing(store, Interposed(store.items, lambda: b.apply_subscription(
        aid, BPROV, eid_b, t_b, "weaver", "past_due", None, _effective(t_b))))
    assert racer.apply_subscription(aid, BPROV, eid_a, t_a, "weaver", "past_due", None, _effective(t_a)) == "applied"
    assert h.subscription(aid)["grace_until"] == t_b + dt.timedelta(days=7)
    assert h.event_processed(BPROV, eid_a) is True and h.event_processed(BPROV, eid_b) is True


def test_reactivation_racing_expire_keeps_the_plan(item_env):
    """A reactivation reads the account plan still on Weaver (canceled, period over, not yet swept) and decides that
    nothing needs changing; the sweep downgrades it before the reactivation commits. The reactivation's ConditionCheck
    on the account-plan version cancels it, the re-read sees Hatchling and it restores Weaver."""
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(days=1), "canceled")
    late = BT0 + dt.timedelta(days=31)
    assert _plan_of(store, aid) == "weaver"
    eid = _eid("react")
    b = _billing(store)
    b.record_event(BPROV, eid, {}, late)
    racer = _billing(store, Interposed(store.items, lambda: _billing(store).expire(late)))
    assert racer.apply_subscription(aid, BPROV, eid, late, "weaver", "active", late + PERIOD, _effective(late)) == "applied"
    assert _plan_of(store, aid) == "weaver" and h.subscription(aid)["status"] == "active"


def test_expire_skips_when_reactivation_committed(item_env):
    """The sweep finds the person through the expiry index and re-reads them; a reactivation (same plan, so the
    account plan is not rewritten) commits before the sweep's transaction. The ConditionCheck on the subscription's
    order_key cancels the sweep: the reactivation wins and nothing is downgraded."""
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(minutes=1), "canceled")
    late = BT0 + dt.timedelta(days=31)
    react = _eid("react")
    sweeper = _billing(store, Interposed(store.items, lambda: _deliver(store, aid, react, late, "active",
                                                                       period_end=late + PERIOD)))
    seen: list[str] = []
    assert sweeper.expire(late, on_expired=seen.append) == 0 and seen == []
    assert _plan_of(store, aid) == "weaver" and h.subscription(aid)["status"] == "active"
    assert _billing(store).expire(late + dt.timedelta(days=1)) == 0  # active: no longer in the expiry index


def test_expire_downgrades_once_and_bumps_the_plan_version(item_env):
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(minutes=1), "canceled")
    _, v = store.bind(PersonScope(aid)).plans.account_plan(aid)
    seen: list[str] = []
    assert _billing(store).expire(BT0 + PERIOD + dt.timedelta(seconds=1), on_expired=seen.append) == 1
    assert seen == [aid]
    assert store.bind(PersonScope(aid)).plans.account_plan(aid) == ("hatchling", v + 1)
    assert _billing(store).expire(BT0 + PERIOD + dt.timedelta(days=1)) == 0


def test_concurrent_sweeps_expire_once(item_env):
    """Two sweeps find the same person; the second commits between the first's read and write. The first's
    condition on the account-plan version (and plan_code <> hatchling) cancels it, so the person is downgraded and
    reported (audited by the caller) once, not twice."""
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(minutes=1), "canceled")
    late, first, second = BT0 + dt.timedelta(days=31), [], []
    racer = _billing(store, Interposed(store.items, lambda: _billing(store).expire(late, on_expired=second.append)))
    assert racer.expire(late, on_expired=first.append) == 0
    assert (first, second) == ([], [aid])
    # v1: weaver on activation (the cancel keeps it); v2: the one downgrade
    assert store.bind(PersonScope(aid)).plans.account_plan(aid) == ("hatchling", 2)


def test_expiry_index_only_while_past_due_or_canceled(item_env):
    store, h = item_env
    aid = _payer_acct(store)
    sub = lambda: store.items.get(keys.subscription_key(aid))  # noqa: E731
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    assert "GSI1PK" not in sub() and "expires_at" not in sub()
    _deliver(store, aid, _eid("f"), BT0 + dt.timedelta(days=1), "past_due")
    s = sub()
    assert s["GSI1PK"] == f"EXP#{keys.shard(aid)}" and s["GSI1SK"] == s["expires_at"] == s["grace_until"]
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(days=2), "canceled")
    assert sub()["expires_at"] == sub()["current_period_end"] and "grace_until" not in sub()
    _deliver(store, aid, _eid("r"), BT0 + dt.timedelta(days=3), "active", period_end=BT0 + 2 * PERIOD)
    assert "GSI1PK" not in sub() and "GSI1SK" not in sub() and "expires_at" not in sub()


def test_account_plan_version_unchanged_when_the_plan_stays(item_env):
    """billing_set_plan writes only on a change: the ledger's reserve conditions on this version."""
    store, h = item_env
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    before = store.bind(PersonScope(aid)).plans.account_plan(aid)
    _deliver(store, aid, _eid("b"), BT0 + dt.timedelta(days=1), "active", period_end=BT0 + 2 * PERIOD)
    assert store.bind(PersonScope(aid)).plans.account_plan(aid) == before
    _deliver(store, aid, _eid("w"), BT0 + dt.timedelta(days=2), "active", "warden", BT0 + 2 * PERIOD)
    assert store.bind(PersonScope(aid)).plans.account_plan(aid) == ("warden", before[1] + 1)


def test_inbox_ttl_set_when_processed(item_env):
    store, h = item_env
    b, eid = _billing(store), _eid("ttl")
    b.record_event(BPROV, eid, {"id": eid, "note": None}, BT0)
    item = store.items.get(keys.billing_event_key(BPROV, eid))
    assert "ttl" not in item and item["payload"] == {"id": eid, "note": None}
    b.mark_processed(BPROV, eid, BT0)
    assert int(store.items.get(keys.billing_event_key(BPROV, eid))["ttl"]) == int(
        (BT0 + dt.timedelta(days=400)).timestamp())


def test_seed_plans_rewrites_only_changed_plans(item_env):
    store, h = item_env
    plans = store.bind(SystemScope("seed")).plans
    v = {p["code"]: p["v"] for p in plans.list()}
    changed = [dict(p, included_uses=30) if p["code"] == "weaver" else p for p in PLANS]
    assert plans.seed_plans(changed) == 1
    after = {p["code"]: p for p in plans.list()}
    assert after["weaver"]["included_uses"] == 30 and after["weaver"]["v"] == v["weaver"] + 1
    assert all(after[c]["v"] == v[c] for c in v if c != "weaver")
    assert plans.seed_plans(changed) == 0


def test_seed_plans_validates_the_catalog(item_env):
    store, h = item_env
    plans = store.bind(SystemScope("seed")).plans
    for bad in ({"overage_mode": "unlimited"}, {"included_uses": -1}, {"code": "a#b"}, {"included_uses": 1.5}):
        with pytest.raises((ValueError, TypeError)):
            plans.seed_plans([dict(PLANS[1], **bad)])


# the ledger's overage check (Task 31 review, mandatory) ---------------------------------------------------------------
LNOW = dt.datetime.now(UTC).replace(microsecond=0)


def test_overage_refused_when_subscription_moved_to_another_plan_between_read_and_write(item_env):
    """Weaver plan, active Weaver subscription, allowance used up: the next reserve is an overage. Between its read
    and its write the subscription moves to Warden (still active) while the account plan is untouched (no version
    change). The reserve's ConditionCheck on the subscription's plan_code cancels it; the re-read sees a subscription
    on another plan, so the use is refused (QuotaExhausted), never billed against the wrong plan."""
    store, h = item_env
    aid = _payer_acct(store)
    h.plant_subscription(aid, "weaver", "active")
    led = store.bind(PersonScope(aid)).ledger
    for _ in range(25):
        led.reserve(aid, str(uuid.uuid4()), LNOW)

    def move():
        sub = store.items.get(keys.subscription_key(aid))
        store.items.write(Put(keys.subscription_key(aid), dict(sub, plan_code="warden", status="active")))

    racing = ItemLedger(Interposed(store.items, move), PersonScope(aid), SALT, store.clock)
    plan_before = store.items.get(keys.account_plan_key(aid))
    with pytest.raises(QuotaExhausted):
        racing.reserve(aid, str(uuid.uuid4()), LNOW)
    assert store.items.get(keys.account_plan_key(aid)) == plan_before  # only the subscription moved
    assert sorted(h.reservation_states(aid)) == ["RESERVED"] * 25


# seed-plans CLI ---------------------------------------------------------------------------------------------------
@pytest.mark.needs_docker
def test_cli_seed_plans_is_idempotent(dynamodb_local, monkeypatch, capsys):
    from remediation import cli
    from remediation.store.dynamo_items import DynamoItemStore
    env = dynamodb_local.new_env()
    try:
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "local")  # dummy credentials for DynamoDB Local
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "local")
        argv = ["seed-plans", "--env", env, "--endpoint-url", dynamodb_local.endpoint, "--region", "us-east-1"]
        assert cli.main(argv) == 0
        assert cli.main(argv) == 0
        out = capsys.readouterr().out.split()
        assert out == ["4", "0"]  # plans written by each run
        store = ItemBackedStore(DynamoItemStore(dynamodb_local.client, env), SALT, backend="dynamodb")
        assert {p["code"] for p in store.bind(SystemScope("probe")).plans.list()} == {"hatchling", "weaver", "warden",
                                                                                      "king"}
    finally:
        dynamodb_local.drop_env(env)
