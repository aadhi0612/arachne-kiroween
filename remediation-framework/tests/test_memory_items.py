import pytest

from decimal import Decimal

from itemstore_conformance import CASES, K, run_conformance
from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, TransactionConflict
from remediation.store.items import Check, Delete, Eq, ItemStore, In, NotExists, Page, Put, Set, Update
from remediation.store.memory_items import MemoryItemStore

INDEXES = {"GSI1": ["GSI1PK", "GSI1SK"]}


def make() -> MemoryItemStore:
    return MemoryItemStore(INDEXES)


MODES = {
    "default": make,
    "gsi_lag": lambda: MemoryItemStore(INDEXES, gsi_lag=True),
    "short_pages": lambda: MemoryItemStore(INDEXES, max_page_items=2),
}


@pytest.mark.parametrize("mode", sorted(MODES))
@pytest.mark.parametrize("name", sorted(CASES))
def test_conformance_case(name, mode):
    CASES[name](MODES[mode]())


@pytest.mark.parametrize("mode", sorted(MODES))
def test_run_conformance_runs_every_case(mode):
    run_conformance(MODES[mode])


def test_satisfies_protocol():
    s: ItemStore = make()
    assert isinstance(s.query("main", "x"), Page)


def test_get_returns_copy_not_internal_state():
    s = make()
    s.write(Put(K("A"), {"l": [1]}))
    s.get(K("A"))["l"].append(2)
    assert s.get(K("A"))["l"] == [1]


def test_put_rejects_conflicting_key_attributes():
    with pytest.raises(ValueError):
        make().write(Put(K("A"), {"PK": "other"}))


def test_write_rejects_check_action():
    with pytest.raises(ValueError):
        make().write(Check(K("A"), NotExists("PK")))


def test_query_unknown_index_and_multiple_sk_conditions_rejected():
    s = make()
    with pytest.raises(ValueError):
        s.query("main", "A", index="NOPE")
    with pytest.raises(ValueError):
        s.query("main", "A", sk_prefix="a", sk_lt="b")


def test_update_cannot_change_key_attributes():
    with pytest.raises(ValueError):
        make().write(Update(K("A"), [Set("PK", "B")]))


def test_transact_token_is_idempotent_and_detects_mismatch():
    s = make()
    acts = [Put(K("A"), {"n": 1}, NotExists("PK"))]
    s.transact(acts, token="t1")
    s.transact(acts, token="t1")  # replay: no ConditionalCheckFailed, no double apply
    with pytest.raises(IdempotentParameterMismatch):
        s.transact([Put(K("B"), {})], token="t1")
    with pytest.raises(TransactionConflict):
        s.transact(acts, token="t2")


def test_transact_token_expires_after_ten_minutes():
    now = [0.0]
    s = MemoryItemStore(INDEXES, clock=lambda: now[0])
    acts = [Put(K("A"), {"n": 1}, NotExists("PK"))]
    s.transact(acts, token="t")
    now[0] = 601
    with pytest.raises(TransactionConflict):  # token forgotten, so it executes again and the condition fails
        s.transact(acts, token="t")


def test_failed_transaction_token_is_not_remembered():
    s = make()
    s.write(Put(K("A"), {}))
    with pytest.raises(TransactionConflict):
        s.transact([Put(K("A"), {}, NotExists("PK"))], token="t")
    s.write(Delete(K("A")))
    s.transact([Put(K("A"), {}, NotExists("PK"))], token="t")


def test_condition_failed_message_does_not_leak_item_values():
    s = make()
    s.write(Put(K("A"), {"secret": "hunter2"}))
    with pytest.raises(ConditionFailed) as e:
        s.write(Put(K("A"), {}, NotExists("PK")))
    assert "hunter2" not in str(e.value)


# GSI eventual consistency ----------------------------------------------------------------------------------------
def test_gsi_lag_hides_writes_until_flush_but_base_table_is_immediate():
    s = MemoryItemStore(INDEXES, gsi_lag=True)
    s.write(Put(K("A", "1"), {"GSI1PK": "Q", "GSI1SK": "a"}))
    assert s.query("main", "Q", index="GSI1").items == []
    assert len(s.query("main", "A").items) == 1  # base table: read-your-writes
    s.flush_indexes()
    assert len(s.query("main", "Q", index="GSI1").items) == 1
    s.write(Delete(K("A", "1")))
    assert len(s.query("main", "Q", index="GSI1").items) == 1  # stale: deletes lag too
    s.flush_indexes()
    assert s.query("main", "Q", index="GSI1").items == []


def test_gsi_lag_returns_stale_item_bodies_so_callers_must_reread_the_base_item():
    s = MemoryItemStore(INDEXES, gsi_lag=True)
    s.write(Put(K("A"), {"GSI1PK": "Q", "GSI1SK": "a", "state": "queued"}))
    s.flush_indexes()
    s.write(Update(K("A"), [Set("state", "claimed")]))
    assert s.query("main", "Q", index="GSI1").items[0]["state"] == "queued"
    assert s.get(K("A"))["state"] == "claimed"


def test_flush_indexes_without_lag_is_a_harmless_noop():
    make().flush_indexes()


# paging ------------------------------------------------------------------------------------------------------------
def test_short_pages_return_next_even_below_limit():
    s = MemoryItemStore(INDEXES, max_page_items=2)
    for n in range(5):
        s.write(Put(K("A", f"E#{n}"), {}))
    p = s.query("main", "A", limit=10)
    assert len(p.items) == 2 and p.next is not None
    assert s.query("main", "A", count_only=True).count == 2


def test_malformed_start_is_a_value_error():
    with pytest.raises(ValueError):
        make().query("main", "A", start={"nope": 1})


def test_in_with_more_than_100_values_rejected():
    s = make()
    s.write(Put(K("A"), {"n": 1}))
    with pytest.raises(ValueError):
        s.write(Update(K("A"), [Set("x", 1)], In("n", list(range(101)))))


# numbers -----------------------------------------------------------------------------------------------------------
def test_float_in_condition_value_rejected():
    s = make()
    s.write(Put(K("A"), {"n": 1}))
    with pytest.raises(TypeError):
        s.write(Update(K("A"), [Set("x", 1)], Eq("n", 1.0)))


def test_int_and_decimal_compare_equal_and_bool_is_not_a_number():
    s = make()
    s.write(Put(K("A"), {"n": 1, "b": True}))
    s.write(Update(K("A"), [Set("x", 1)], Eq("n", Decimal(1))))
    with pytest.raises(ConditionFailed):
        s.write(Update(K("A"), [Set("x", 2)], Eq("b", 1)))


# token fingerprint -------------------------------------------------------------------------------------------------
def test_token_fingerprint_ignores_dict_and_set_order():
    s = make()
    s.transact([Put(K("A"), {"a": 1, "b": {"x", "y", "z"}})], token="t")
    s.transact([Put(K("A"), {"b": {"z", "y", "x"}, "a": 1})], token="t")  # same content: replay, no mismatch
    with pytest.raises(IdempotentParameterMismatch):
        s.transact([Put(K("A"), {"a": 2, "b": {"x", "y", "z"}})], token="t")


# TTL ---------------------------------------------------------------------------------------------------------------
def test_expired_items_stay_until_purge_expired():
    s = make()
    s.write(Put(K("old"), {"ttl": 100}))
    s.write(Put(K("new"), {"ttl": 300}))
    s.write(Put(K("none"), {}))
    assert s.get(K("old")) is not None
    s.purge_expired(200)
    assert s.get(K("old")) is None
    assert s.get(K("new")) is not None and s.get(K("none")) is not None


def test_purge_expired_custom_attribute_and_boundary():
    s = make()
    s.write(Put(K("a"), {"expires": 200}))
    s.purge_expired(199, attr="expires")
    assert s.get(K("a")) is not None
    s.purge_expired(200, attr="expires")
    assert s.get(K("a")) is None


def test_purge_then_gsi_lag_still_shows_item_until_flush():
    s = MemoryItemStore(INDEXES, gsi_lag=True)
    s.write(Put(K("a"), {"ttl": 1, "GSI1PK": "Q", "GSI1SK": "x"}))
    s.flush_indexes()
    s.purge_expired(10)
    assert len(s.query("main", "Q", index="GSI1").items) == 1
    s.flush_indexes()
    assert s.query("main", "Q", index="GSI1").items == []


# fault injection ---------------------------------------------------------------------------------------------------
class Boom(Exception):
    pass


def test_fail_next_raises_once_and_applies_nothing():
    s = make()
    s.fail_next("transact", Boom("throttled"))
    with pytest.raises(Boom):
        s.transact([Put(K("A"), {})])
    assert s.get(K("A")) is None
    s.transact([Put(K("A"), {})])
    assert s.get(K("A")) is not None


def test_fail_next_applies_to_named_operation_only_and_queues():
    s = make()
    s.fail_next("get", Boom("x"))
    s.fail_next("get", Boom("y"))
    s.write(Put(K("A"), {}))  # unaffected
    with pytest.raises(Boom, match="x"):
        s.get(K("A"))
    with pytest.raises(Boom, match="y"):
        s.get(K("A"))
    assert s.get(K("A")) is not None


def test_crash_after_transact_applies_then_raises_and_token_retry_is_safe():
    s = make()
    acts = [Put(K("A"), {"n": 1}, NotExists("PK"))]
    s.fail_next("transact", Boom("response lost"), after=True)
    with pytest.raises(Boom):
        s.transact(acts, token="t")
    assert s.get(K("A")) is not None  # it did commit
    s.transact(acts, token="t")  # the retry is a no-op instead of a ConditionalCheckFailed
    with pytest.raises(TransactionConflict):
        s.transact(acts, token="other")


def test_fail_next_rejects_unknown_operation():
    with pytest.raises(ValueError):
        make().fail_next("frobnicate", Boom())


def test_tuples_and_nan_in_values_rejected():
    s = make()
    with pytest.raises(TypeError):
        s.write(Put(K("A"), {"t": (1, 2)}))
    with pytest.raises(ValueError):
        s.write(Put(K("A"), {"n": Decimal("NaN")}))
    s.write(Put(K("A"), {"ttl": 5}))
    s.purge_expired(10)  # no NaN can have been stored to break the comparison
    assert s.get(K("A")) is None


def test_failed_validation_in_transaction_applies_nothing():
    s = make()
    with pytest.raises(TypeError):
        s.transact([Put(K("A"), {}), Update(K("B"), [Set("x", 1)], Eq("n", 1.5))])
    assert s.get(K("A")) is None
