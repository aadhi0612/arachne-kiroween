"""Backend-agnostic ItemStore conformance suite.

Run it against any backend with `run_conformance(factory)` where `factory()` returns a fresh, empty ItemStore whose
table `main` has a sparse GSI named `GSI1` keyed on `GSI1PK`/`GSI1SK`. TASK 27: create every GSI with
ProjectionType=ALL (the in-memory engine returns full items from index queries), and, for the TTL case, either leave
TTL disabled on `ttl` or accept that it is only deterministic right after the write. Individual cases are in `CASES` (name -> callable
taking a store) so a test module can parametrise over them. Cases assume nothing beyond the ItemStore contract: they page
until `next` is None (a backend may or may not emit a final empty continuation) and never rely on internal state.
"""
from __future__ import annotations

from collections.abc import Callable
from decimal import Decimal

import pytest

from remediation.store.errors import ConditionFailed, TransactionConflict
from remediation.store.items import (
    Add,
    And,
    BeginsWith,
    Check,
    Delete,
    Eq,
    Exists,
    Ge,
    Gt,
    In,
    ItemKey,
    ItemStore,
    Le,
    Lt,
    Ne,
    Not,
    NotExists,
    Or,
    Put,
    Remove,
    Set,
    Update,
)


def K(pk: str, sk: str = "S") -> ItemKey:
    return ItemKey("main", pk, sk)


def _settle(store: ItemStore) -> None:
    """GSIs are eventually consistent: a backend that models lag exposes flush_indexes(); others are synchronous."""
    flush = getattr(store, "flush_indexes", None)
    if flush is not None:
        flush()


def _count(store: ItemStore, pk: str, **kw) -> int:
    """Select=COUNT is per page on DynamoDB, so a caller must sum across pages."""
    total, start = 0, None
    while True:
        page = store.query("main", pk, start=start, count_only=True, **kw)
        total += page.count
        if page.next is None:
            return total
        start = page.next


def _all(store: ItemStore, pk: str, **kw) -> list[dict]:
    out, start = [], None
    while True:
        page = store.query("main", pk, start=start, **kw)
        out += page.items
        if page.next is None:
            return out
        start = page.next


def put_if_not_exists_twice_fails(store):
    store.write(Put(K("A"), {"n": 1}, NotExists("PK")))
    with pytest.raises(ConditionFailed):
        store.write(Put(K("A"), {"n": 2}, NotExists("PK")))
    assert store.get(K("A"))["n"] == 1


def put_returns_item_with_keys_and_get_missing_is_none(store):
    assert store.get(K("none")) is None
    store.write(Put(K("A", "x"), {"n": 1}))
    assert store.get(K("A", "x")) == {"PK": "A", "SK": "x", "n": 1}
    assert store.get(K("A", "x"), consistent=False)["n"] == 1


def put_replaces_whole_item(store):
    store.write(Put(K("A"), {"a": 1, "b": 2}))
    store.write(Put(K("A"), {"c": 3}))
    assert store.get(K("A")) == {"PK": "A", "SK": "S", "c": 3}


def delete_with_condition(store):
    store.write(Put(K("A"), {"v": 1}))
    with pytest.raises(ConditionFailed):
        store.write(Delete(K("A"), Eq("v", 2)))
    store.write(Delete(K("A"), Eq("v", 1)))
    assert store.get(K("A")) is None
    store.write(Delete(K("A")))  # deleting nothing is fine
    with pytest.raises(ConditionFailed):
        store.write(Delete(K("A"), Exists("PK")))


def transact_all_or_nothing(store):
    store.write(Put(K("C"), {"v": 1}))
    with pytest.raises(TransactionConflict) as e:
        store.transact(
            [
                Put(K("A"), {"n": 1}),
                Put(K("B"), {"n": 1}),
                Check(K("C"), Eq("v", 99)),
            ]
        )
    assert e.value.reasons == [None, None, "ConditionalCheckFailed"]
    assert store.get(K("A")) is None
    assert store.get(K("B")) is None
    assert store.get(K("C"))["v"] == 1


def transact_applies_all_actions(store):
    store.write(Put(K("U"), {"n": 1}))
    store.write(Put(K("D"), {"n": 1}))
    store.transact(
        [
            Put(K("P"), {"n": 1}, NotExists("PK")),
            Update(K("U"), [Add("n", 4), Set("s", "x")]),
            Delete(K("D")),
            Check(K("P2"), NotExists("PK")),
        ]
    )
    assert store.get(K("P"))["n"] == 1
    assert store.get(K("U"))["n"] == 5 and store.get(K("U"))["s"] == "x"
    assert store.get(K("D")) is None


def transact_rejects_two_actions_one_item(store):
    with pytest.raises(ValueError):
        store.transact([Put(K("A"), {"n": 1}), Check(K("A"), NotExists("PK"))])
    assert store.get(K("A")) is None


def transact_rejects_101_actions(store):
    with pytest.raises(ValueError):
        store.transact([Put(K(f"K{i}"), {"n": i}) for i in range(101)])
    assert store.get(K("K0")) is None


def transact_accepts_100_actions(store):
    store.transact([Put(K(f"K{i}"), {"n": i}) for i in range(100)])
    assert store.get(K("K99"))["n"] == 99


def transact_reports_failing_update_and_delete_reasons(store):
    store.write(Put(K("U"), {"v": 1}))
    with pytest.raises(TransactionConflict) as e:
        store.transact([Update(K("U"), [Set("v", 2)], Eq("v", 9)), Delete(K("Z"), Exists("PK")), Put(K("N"), {})])
    assert e.value.reasons == ["ConditionalCheckFailed", "ConditionalCheckFailed", None]
    assert store.get(K("U"))["v"] == 1


def transact_get_returns_items_in_order(store):
    store.write(Put(K("A"), {"n": 1}))
    store.write(Put(K("C"), {"n": 3}))
    got = store.transact_get([K("C"), K("B"), K("A")])
    assert [g and g["n"] for g in got] == [3, None, 1]


def update_add_and_condition_on_version(store):
    store.write(Put(K("A"), {"v": 1, "bal": 10}))
    store.write(Update(K("A"), [Add("bal", 5), Set("v", 2)], Eq("v", 1)))
    assert store.get(K("A"))["bal"] == 15
    with pytest.raises(ConditionFailed):
        store.write(Update(K("A"), [Add("bal", 5), Set("v", 3)], Eq("v", 1)))
    item = store.get(K("A"))
    assert item["bal"] == 15 and item["v"] == 2


def update_add_creates_missing_attribute_and_item(store):
    store.write(Update(K("N"), [Add("hits", 1)]))
    store.write(Update(K("N"), [Add("hits", 2), Add("other", -1)]))
    assert store.get(K("N")) == {"PK": "N", "SK": "S", "hits": 3, "other": -1}


def update_set_and_remove(store):
    store.write(Put(K("A"), {"a": 1, "b": 2}))
    store.write(Update(K("A"), [Remove("a"), Set("c", 3)]))
    assert store.get(K("A")) == {"PK": "A", "SK": "S", "b": 2, "c": 3}
    store.write(Update(K("A"), [Remove("never_there")]))


def update_with_not_exists_condition_does_not_create(store):
    with pytest.raises(ConditionFailed):
        store.write(Update(K("ghost"), [Set("a", 1)], Exists("PK")))
    assert store.get(K("ghost")) is None


def condition_operators(store):
    store.write(Put(K("A"), {"n": 5, "s": "IDENT#x", "t": "a"}))
    ok = [
        Eq("n", 5),
        Ne("n", 6),
        Lt("n", 6),
        Le("n", 5),
        Gt("n", 4),
        Ge("n", 5),
        In("t", ["a", "b"]),
        BeginsWith("s", "IDENT#"),
        Exists("n"),
        NotExists("missing"),
        And(Eq("n", 5), Eq("t", "a")),
        Or(Eq("n", 0), Eq("t", "a")),
        Not(Eq("n", 0)),
    ]
    bad = [
        Eq("n", 6),
        Eq("missing", 1),
        Lt("n", 5),
        Gt("missing", 0),
        In("t", ["b"]),
        BeginsWith("s", "X"),
        BeginsWith("missing", "X"),
        Exists("missing"),
        NotExists("n"),
        And(Eq("n", 5), Eq("t", "b")),
        Or(Eq("n", 0), Eq("t", "b")),
        Not(Eq("n", 5)),
    ]
    for c in ok:
        store.write(Update(K("A"), [Set("hit", 1)], c))
    for c in bad:
        with pytest.raises(ConditionFailed):
            store.write(Update(K("A"), [Set("hit", 2)], c))
    assert store.get(K("A"))["hit"] == 1


def condition_ne_on_absent_attribute(store):
    """`<>` against an absent attribute is true (spec 2.4 `plan_code <> hatchling` relies on it, with an absent plan
    item meaning Hatchling). VERIFIED on DynamoDB Local 2.6.1 in Task 27, for an absent attribute and an absent item."""
    store.write(Put(K("A"), {"n": 1}))
    store.write(Update(K("A"), [Set("hit", 1)], Ne("missing", 1)))
    store.write(Update(K("A"), [Set("hit", 2)], NotExists("missing")))
    assert store.get(K("A"))["hit"] == 2


def gsi_sparse_only_items_with_attr(store):
    store.write(Put(K("A", "1"), {"GSI1PK": "Q", "GSI1SK": "b"}))
    store.write(Put(K("A", "2"), {"GSI1PK": "Q", "GSI1SK": "a"}))
    store.write(Put(K("A", "3"), {"other": 1}))
    store.write(Put(K("A", "4"), {"GSI1PK": "Q"}))  # PK without SK: not indexed
    _settle(store)
    got = _all(store, "Q", index="GSI1")
    assert [i["SK"] for i in got] == ["2", "1"]  # ordered by GSI1SK
    store.write(Update(K("A", "1"), [Remove("GSI1PK")]))
    _settle(store)
    assert [i["SK"] for i in _all(store, "Q", index="GSI1")] == ["2"]


def gsi_sk_prefix_and_desc(store):
    for n, sk in enumerate(["EXP#1", "EXP#2", "OTHER#1"]):
        store.write(Put(K("A", str(n)), {"GSI1PK": "P", "GSI1SK": sk}))
    _settle(store)
    got = _all(store, "P", index="GSI1", sk_prefix="EXP#", forward=False)
    assert [i["GSI1SK"] for i in got] == ["EXP#2", "EXP#1"]


def query_sk_byte_order(store):
    for sk in ["IDENT#github#10", "IDENT#github#9", "IDENT#google#1", "PROFILE"]:
        store.write(Put(K("A", sk), {}))
    got = [i["SK"] for i in _all(store, "A")]
    assert got == ["IDENT#github#10", "IDENT#github#9", "IDENT#google#1", "PROFILE"]
    assert "IDENT#github#10" < "IDENT#github#9" < "IDENT#google#1"
    ids = [i["SK"] for i in _all(store, "A", sk_prefix="IDENT#")]
    assert ids == got[:3]
    store.write(Put(K("B", "b"), {}))
    store.write(Put(K("B", "Z"), {}))  # uppercase sorts before lowercase in byte order
    assert [i["SK"] for i in _all(store, "B")] == ["Z", "b"]


def query_other_partitions_not_returned(store):
    store.write(Put(K("A", "1"), {}))
    store.write(Put(K("AB", "1"), {}))
    assert len(_all(store, "A")) == 1


def query_range_conditions(store):
    for sk in "abcde":
        store.write(Put(K("A", sk), {}))
    assert [i["SK"] for i in _all(store, "A", sk_lt="c")] == ["a", "b"]
    assert [i["SK"] for i in _all(store, "A", sk_le="c")] == ["a", "b", "c"]
    assert [i["SK"] for i in _all(store, "A", sk_between=("b", "d"))] == ["b", "c", "d"]


def query_desc_limit_and_start_pagination(store):
    for n in range(5):
        store.write(Put(K("A", f"E#{n}"), {"n": n}))
    p1 = store.query("main", "A", forward=False, limit=2)
    assert [i["n"] for i in p1.items] == [4, 3]
    assert p1.next is not None
    p2 = store.query("main", "A", forward=False, limit=2, start=p1.next)
    assert [i["n"] for i in p2.items] == [2, 1]
    assert p2.next is not None
    p3 = store.query("main", "A", forward=False, limit=2, start=p2.next)
    assert [i["n"] for i in p3.items] == [0]
    # forward pagination covers everything once
    seen = [i["n"] for i in _all(store, "A", limit=2)]
    assert seen == [0, 1, 2, 3, 4]


def query_limit_one_returns_first(store):
    for n in range(3):
        store.write(Put(K("A", f"E#{n}"), {"n": n}))
    assert [i["n"] for i in store.query("main", "A", limit=1).items] == [0]


def count_only(store):
    for n in range(4):
        store.write(Put(K("A", f"E#{n}"), {}))
    assert _count(store, "A") == 4
    assert store.query("main", "A", count_only=True).items == []
    assert _count(store, "A", sk_prefix="E#1") == 1
    assert _count(store, "nobody") == 0


def ttl_item_still_returned_after_expiry(store):
    """An expired item is still readable until the backend's TTL sweep runs (DynamoDB deletes lazily, so readers must
    compare timestamps themselves). On a backend with TTL enabled this is only deterministic right after the write."""
    store.write(Put(K("S1"), {"ttl": 1}))  # epoch second 1: long expired
    assert store.get(K("S1"))["ttl"] == 1
    assert len(_all(store, "S1")) == 1
    store.write(Update(K("S1"), [Set("seen", True)], Eq("ttl", 1)))


def item_over_400kb_is_rejected(store):
    with pytest.raises(ValueError):
        store.write(Put(K("BIG"), {"blob": "x" * 410_000}))
    assert store.get(K("BIG")) is None
    store.write(Put(K("BIG"), {"blob": "x" * 300_000}))
    with pytest.raises(ValueError):
        store.write(Update(K("BIG"), [Set("more", "y" * 150_000)]))
    assert "more" not in store.get(K("BIG"))


def base_table_query_reads_own_writes(store):
    """Callers needing read-your-writes must use the base table (strongly consistent), never a GSI."""
    store.write(Put(K("A", "1"), {"GSI1PK": "Q", "GSI1SK": "x"}))
    assert [i["SK"] for i in _all(store, "A")] == ["1"]
    assert store.get(K("A", "1"))["GSI1PK"] == "Q"
    assert store.transact_get([K("A", "1")])[0] is not None


def numbers_are_decimal(store):
    """Contract: numbers come back as Decimal (ints accepted and normalised); floats are rejected like boto3."""
    store.write(Put(K("A"), {"n": 5, "d": Decimal("1.5"), "flag": True, "nested": {"x": [1, 2]}}))
    item = store.get(K("A"))
    assert isinstance(item["n"], Decimal) and item["n"] == 5
    assert item["d"] == Decimal("1.5")
    assert item["flag"] is True
    assert all(isinstance(v, Decimal) for v in item["nested"]["x"])
    store.write(Update(K("A"), [Add("n", 2), Add("d", Decimal("0.25"))], Eq("n", 5)))
    item = store.get(K("A"))
    assert item["n"] == 7 and item["d"] == Decimal("1.75") and isinstance(item["n"], Decimal)
    store.write(Update(K("A"), [Set("n", 9)], And(Gt("n", Decimal("6.5")), Lt("n", 8))))
    with pytest.raises(TypeError):
        store.write(Put(K("F"), {"n": 1.5}))
    with pytest.raises(TypeError):
        store.write(Update(K("A"), [Add("n", 0.5)]))
    with pytest.raises(TypeError):
        store.write(Update(K("A"), [Set("n", 0.5)]))
    with pytest.raises(TypeError):
        store.write(Put(K("F"), {"x": [1.5]}))
    assert store.get(K("F")) is None


def update_rejects_overlapping_paths(store):
    store.write(Put(K("A"), {"v": 1}))
    for ops in ([Add("v", 1), Set("v", 5)], [Set("v", 1), Set("v", 2)], [Set("v", 1), Remove("v")]):
        with pytest.raises(ValueError):
            store.write(Update(K("A"), ops))
    assert store.get(K("A"))["v"] == 1


def rejects_invalid_keys_and_gsi_attributes(store):
    with pytest.raises(ValueError):
        store.write(Put(ItemKey("main", "", "S"), {}))
    with pytest.raises(ValueError):
        store.write(Put(ItemKey("main", "A", ""), {}))
    with pytest.raises(ValueError):
        store.write(Put(K("A"), {"GSI1PK": "", "GSI1SK": "x"}))
    with pytest.raises(ValueError):
        store.write(Put(K("A"), {"GSI1PK": "Q", "GSI1SK": 5}))
    with pytest.raises(ValueError):
        store.write(Update(K("U"), [Set("GSI1SK", "")]))
    assert store.get(K("A")) is None and store.get(K("U")) is None


def rejects_empty_sets(store):
    with pytest.raises(ValueError):
        store.write(Put(K("A"), {"s": set()}))
    with pytest.raises(ValueError):
        store.write(Put(K("A"), {"nested": {"s": frozenset()}}))
    store.write(Put(K("A"), {"s": {"a"}}))


def query_rejects_reversed_between(store):
    with pytest.raises(ValueError):
        store.query("main", "A", sk_between=("z", "a"))


def transact_over_4mb_is_rejected(store):
    blob = "x" * 350_000
    with pytest.raises(ValueError):
        store.transact([Put(K(f"B{i}"), {"blob": blob}) for i in range(12)])  # ~4.2 MB in total
    assert store.get(K("B0")) is None
    store.transact([Put(K(f"B{i}"), {"blob": blob}) for i in range(10)])  # ~3.5 MB
    assert store.get(K("B9")) is not None


def validation_runs_before_conditions(store):
    """Invalid requests are rejected whatever the conditions would say: a false (or short-circuited) condition must not
    mask an overlapping path, a float, an oversized IN list or a non-finite number."""
    store.write(Put(K("A"), {"n": 1}))
    false = Eq("n", 99)
    bad_updates = [
        (TypeError, [Set("x", 1.5)], false),
        (ValueError, [Set("v", 1), Set("v", 2)], false),
        (ValueError, [Add("v", 1), Set("v", 5)], false),
        (TypeError, [Set("x", 1)], And(Eq("n", 99), Eq("n", 1.0))),
        (TypeError, [Set("x", 1)], Or(Eq("n", 1), Eq("n", 1.0))),
        (ValueError, [Set("x", 1)], And(Eq("n", 99), In("n", list(range(101))))),
        (TypeError, [Set("x", 1)], Not(Or(Eq("n", 1), Gt("n", 2.5)))),
        (ValueError, [Set("x", Decimal("NaN"))], false),
        (ValueError, [Set("x", Decimal("Infinity"))], None),
    ]
    for exc, ops, cond in bad_updates:
        with pytest.raises(exc):
            store.write(Update(K("A"), ops, cond))
        with pytest.raises(exc):
            store.transact([Update(K("A"), ops, cond)])
    with pytest.raises(TypeError):
        store.write(Put(K("A"), {"x": 1.5}, false))
    with pytest.raises(TypeError):
        store.write(Delete(K("A"), And(false, Eq("n", 1.5))))
    with pytest.raises(TypeError):
        store.transact([Check(K("A"), Or(Eq("n", 1), Eq("n", 1.5)))])
    assert store.get(K("A")) == {"PK": "A", "SK": "S", "n": 1}


def numbers_outside_dynamodb_range_are_rejected(store):
    big = Decimal("9" * 38)
    store.write(Put(K("A"), {"n": big}))
    with pytest.raises(ValueError):
        store.write(Put(K("B"), {"n": Decimal("9" * 39)}))
    with pytest.raises(ValueError):
        store.write(Update(K("A"), [Add("n", Decimal("0.5"))]))  # 38 nines plus .5 needs 39 significant digits
    assert store.get(K("A"))["n"] == big
    # magnitude: DynamoDB stores 1E-130 .. 9.99...E+125 (either sign); verified on DynamoDB Local (Task 27)
    for ok in (Decimal("1E-130"), Decimal("-1E-130"), Decimal("9.9E+125"), Decimal("-9.9E+125"), Decimal(0)):
        store.write(Put(K("R"), {"n": ok}))
        assert store.get(K("R"))["n"] == ok
    for bad in (Decimal("1E+126"), Decimal("-1E+126"), Decimal("1E-131"), Decimal("-1E-131")):
        with pytest.raises(ValueError):
            store.write(Put(K("R2"), {"n": bad}))
        with pytest.raises(ValueError):
            store.write(Update(K("R"), [Set("n", bad)]))
    store.write(Put(K("R"), {"n": Decimal("9E+125")}))
    with pytest.raises(ValueError):
        store.write(Update(K("R"), [Add("n", Decimal("1E+125"))]))  # 1.0E+126: overflow
    assert store.get(K("R"))["n"] == Decimal("9E+125") and store.get(K("R2")) is None


def query_rejects_empty_pk_and_foreign_start_key(store):
    with pytest.raises(ValueError):
        store.query("main", "")
    store.write(Put(K("A", "1"), {}))
    store.write(Put(K("B", "1"), {}))
    page = store.query("main", "A", limit=1)
    with pytest.raises(ValueError):
        store.query("main", "B", start={"PK": "A", "SK": "1"})
    assert page.items


def page_at_exact_limit_returns_next(store):
    """Rule: `next` is set whenever Limit is reached (DynamoDB returns LastEvaluatedKey even if nothing is left); the
    following page is then empty with next None."""
    for n in range(2):
        store.write(Put(K("A", f"E#{n}"), {}))
    page = store.query("main", "A", limit=2)
    assert len(page.items) == 2 and page.next is not None
    last = store.query("main", "A", limit=2, start=page.next)
    assert last.items == [] and last.next is None


def rejects_empty_in_and_empty_and_or_and_empty_update(store):
    """DynamoDB has no syntax for `IN ()`, an empty AND/OR, or an update with no operations (transactions require an
    UpdateExpression), so both backends refuse them."""
    store.write(Put(K("A"), {"n": 1}))
    for cond in (In("n", []), And(), Or(), Not(And())):
        with pytest.raises(ValueError):
            store.write(Update(K("A"), [Set("x", 1)], cond))
    with pytest.raises(ValueError):
        store.write(Update(K("A"), []))
    with pytest.raises(ValueError):
        store.transact([Update(K("A"), [])])
    assert store.get(K("A")) == {"PK": "A", "SK": "S", "n": 1}


def tables_are_separate_keyspaces(store):
    store.write(Put(ItemKey("main", "A", "S"), {"t": "main"}))
    store.write(Put(ItemKey("ledger", "A", "S"), {"t": "ledger"}))
    assert store.get(ItemKey("ledger", "A", "S"))["t"] == "ledger"
    assert store.query("ledger", "A").items[0]["t"] == "ledger"


def indexes_are_per_table(store):
    """Each table has only the GSIs schema.TABLES gives it: ledger has GSI1 only, audit none."""
    store.query("ledger", "A", index="GSI1")
    for table, index in (("ledger", "GSI2"), ("ledger", "GSI3"), ("audit", "GSI1"), ("billing", "GSI2")):
        with pytest.raises(ValueError):
            store.query(table, "A", index=index)
    # GSI2PK is a key attribute on main (must be a non-empty string) but an ordinary attribute on ledger
    store.write(Put(ItemKey("ledger", "A", "S"), {"GSI2PK": 5}))
    assert store.get(ItemKey("ledger", "A", "S"))["GSI2PK"] == 5
    with pytest.raises(ValueError):
        store.write(Put(K("A"), {"GSI2PK": 5}))
    with pytest.raises(ValueError):
        store.get(ItemKey("nope", "A", "S"))
    with pytest.raises(ValueError):
        store.query("nope", "A")


def trailing_zeros_are_not_significant_digits(store):
    """DynamoDB counts significant digits: 10**38 has one, so it fits the 38-digit limit."""
    for n in (10**38, Decimal("1E+38"), 12 * 10**50, Decimal("-4" + "0" * 60)):
        store.write(Put(K("Z"), {"n": n}))
        assert store.get(K("Z"))["n"] == Decimal(n)
    with pytest.raises(ValueError):
        store.write(Put(K("Z2"), {"n": Decimal("1" * 39 + "000")}))  # 39 significant digits


def transact_rejects_non_actions(store):
    for bad in (["nope"], [Put(K("A"), {}), object()], [ItemKey("main", "A", "S")]):
        with pytest.raises(ValueError):
            store.transact(bad)
    assert store.get(K("A")) is None


CASES: dict[str, Callable[[ItemStore], None]] = {
    name: fn for name, fn in globals().items() if callable(fn) and fn.__module__ == __name__ and not name.startswith("_") and name != "K" and name != "run_conformance"
}


def run_conformance(factory: Callable[[], ItemStore], only: list[str] | None = None) -> None:
    for name, case in CASES.items():
        if only is None or name in only:
            case(factory())
