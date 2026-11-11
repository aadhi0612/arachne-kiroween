import pytest

from itemstore_conformance import CASES, K, run_conformance
from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, TransactionConflict
from remediation.store.items import Check, Delete, ItemStore, NotExists, Page, Put, Set, Update
from remediation.store.memory_items import MemoryItemStore

INDEXES = {"GSI1": ["GSI1PK", "GSI1SK"]}


def make() -> MemoryItemStore:
    return MemoryItemStore(INDEXES)


@pytest.mark.parametrize("name", sorted(CASES))
def test_conformance_case(name):
    CASES[name](make())


def test_run_conformance_runs_every_case():
    run_conformance(make)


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
