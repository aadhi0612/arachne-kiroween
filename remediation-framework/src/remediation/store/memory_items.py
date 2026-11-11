"""In-memory ItemStore: one global lock, DynamoDB semantics (see items.py). Test double and local-dev backend."""
from __future__ import annotations

import copy
import json
import threading
import time
from collections.abc import Callable

from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, TransactionConflict
from remediation.store.items import (
    MAX_ITEM_BYTES,
    MAX_TRANSACT_ACTIONS,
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
    Le,
    Lt,
    Ne,
    Not,
    NotExists,
    Or,
    Page,
    Put,
    Remove,
    Set,
    Update,
)

TOKEN_TTL_S = 600  # DynamoDB honours a ClientRequestToken for 10 minutes
_MISSING = object()


def _bytes(v: str) -> bytes:
    return v.encode("utf-8")  # DynamoDB orders string keys by UTF-8 bytes, which differs from str order for non-BMP


def _comparable(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return True
    return type(a) is type(b) and isinstance(a, (str, bytes))


def _cmp(a, b):
    """Ordering key for two comparable values (strings by UTF-8 bytes)."""
    return (_bytes(a), _bytes(b)) if isinstance(a, str) else (a, b)


def _eval(cond, item: dict | None) -> bool:
    it = item or {}
    if isinstance(cond, Exists):
        return cond.attr in it
    if isinstance(cond, NotExists):
        return cond.attr not in it
    if isinstance(cond, Eq):
        v = it.get(cond.attr, _MISSING)
        return v is not _MISSING and _comparable(v, cond.value) and v == cond.value
    if isinstance(cond, Ne):
        v = it.get(cond.attr, _MISSING)
        return v is _MISSING or not (_comparable(v, cond.value) and v == cond.value)
    if isinstance(cond, (Lt, Le, Gt, Ge)):
        v = it.get(cond.attr, _MISSING)
        if v is _MISSING or not _comparable(v, cond.value):
            return False
        a, b = _cmp(v, cond.value)
        return {Lt: a < b, Le: a <= b, Gt: a > b, Ge: a >= b}[type(cond)]
    if isinstance(cond, In):
        v = it.get(cond.attr, _MISSING)
        return v is not _MISSING and any(_comparable(v, x) and v == x for x in cond.values)
    if isinstance(cond, BeginsWith):
        v = it.get(cond.attr, _MISSING)
        return isinstance(v, str) and v.startswith(cond.prefix)
    if isinstance(cond, And):
        return all(_eval(c, item) for c in cond.conds)
    if isinstance(cond, Or):
        return any(_eval(c, item) for c in cond.conds)
    if isinstance(cond, Not):
        return not _eval(cond.cond, item)
    raise ValueError(f"unknown condition {cond!r}")


def _size(item: dict) -> int:
    return len(json.dumps(item, sort_keys=True, default=str).encode("utf-8"))


class MemoryItemStore:
    """`index_attrs` maps a GSI name to its [partition attr, sort attr], e.g. {"GSI1": ["GSI1PK", "GSI1SK"]}.

    A GSI is sparse: an item is indexed only when it has both attributes. Reads are always consistent here. Expired
    TTL items are never removed (DynamoDB deletes them lazily, so readers must compare timestamps themselves).
    """

    def __init__(self, index_attrs: dict[str, list[str]] | None = None, *, clock: Callable[[], float] = time.monotonic):
        self._indexes = {n: (a[0], a[1]) for n, a in (index_attrs or {}).items()}
        self._items: dict[tuple[str, str, str], dict] = {}
        self._tokens: dict[str, tuple[float, str]] = {}
        self._lock = threading.RLock()
        self._clock = clock

    # reads --------------------------------------------------------------------------------------------------------
    def get(self, key: ItemKey, consistent: bool = True) -> dict | None:
        with self._lock:
            return copy.deepcopy(self._items.get((key.table, key.pk, key.sk)))

    def transact_get(self, keys: list[ItemKey]) -> list[dict | None]:
        self._check_distinct(keys, "keys")
        with self._lock:
            return [copy.deepcopy(self._items.get((k.table, k.pk, k.sk))) for k in keys]

    def query(
        self,
        table: str,
        pk: str,
        *,
        index: str | None = None,
        sk_prefix: str | None = None,
        sk_lt: str | None = None,
        sk_le: str | None = None,
        sk_between: tuple[str, str] | None = None,
        forward: bool = True,
        limit: int | None = None,
        start: dict | None = None,
        count_only: bool = False,
    ) -> Page:
        if sum(c is not None for c in (sk_prefix, sk_lt, sk_le, sk_between)) > 1:
            raise ValueError("at most one sort-key condition")
        if index is not None and index not in self._indexes:
            raise ValueError(f"unknown index {index!r}")
        if limit is not None and limit < 1:
            raise ValueError("limit must be positive")
        pk_attr, sk_attr = self._indexes[index] if index else ("PK", "SK")

        def order(item: dict) -> tuple:
            t = (_bytes(item[sk_attr]),)
            return t + (_bytes(item["PK"]), _bytes(item["SK"])) if index else t

        def matches_sk(v: str) -> bool:
            b = _bytes(v)
            if sk_prefix is not None:
                return b.startswith(_bytes(sk_prefix))
            if sk_lt is not None:
                return b < _bytes(sk_lt)
            if sk_le is not None:
                return b <= _bytes(sk_le)
            if sk_between is not None:
                return _bytes(sk_between[0]) <= b <= _bytes(sk_between[1])
            return True

        with self._lock:
            rows = [
                i
                for (t, _p, _s), i in self._items.items()
                if t == table and i.get(pk_attr) == pk and isinstance(i.get(sk_attr), str) and matches_sk(i[sk_attr])
            ]
            rows.sort(key=order, reverse=not forward)
            if start is not None:
                mark = order(start)
                rows = [r for r in rows if (order(r) > mark if forward else order(r) < mark)]
            more = limit is not None and len(rows) > limit
            if limit is not None:
                rows = rows[:limit]
            nxt = None
            if more:
                last = rows[-1]
                nxt = {k: last[k] for k in ("PK", "SK", pk_attr, sk_attr)}
            if count_only:
                return Page([], nxt, count=len(rows))
            return Page(copy.deepcopy(rows), nxt)

    # writes -------------------------------------------------------------------------------------------------------
    def write(self, action) -> None:
        if isinstance(action, Check) or not isinstance(action, (Put, Update, Delete)):
            raise ValueError("write() takes Put, Update or Delete")
        with self._lock:
            try:
                self._apply_all([action])
            except TransactionConflict as e:
                raise ConditionFailed("condition failed") from e

    def transact(self, actions: list, token: str | None = None) -> None:
        if not actions:
            raise ValueError("a transaction needs at least one action")
        if len(actions) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} actions per transaction")
        self._check_distinct([a.key for a in actions], "actions")
        fingerprint = repr(actions)
        with self._lock:
            now = self._clock()
            self._tokens = {t: v for t, v in self._tokens.items() if now - v[0] < TOKEN_TTL_S}
            if token is not None and token in self._tokens:
                if self._tokens[token][1] != fingerprint:
                    raise IdempotentParameterMismatch(f"token {token!r} reused with different actions")
                return
            self._apply_all(actions)
            if token is not None:
                self._tokens[token] = (now, fingerprint)

    # internals ----------------------------------------------------------------------------------------------------
    @staticmethod
    def _check_distinct(keys: list[ItemKey], what: str) -> None:
        if len(keys) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} {what}")
        seen = {(k.table, k.pk, k.sk) for k in keys}
        if len(seen) != len(keys):
            raise ValueError(f"two {what} target the same item")

    def _apply_all(self, actions: list) -> None:
        """Evaluate every condition, build every new item, then commit: nothing is applied unless all succeed."""
        reasons: list[str | None] = []
        staged: list[tuple[tuple[str, str, str], dict | None]] = []
        for a in actions:
            k = (a.key.table, a.key.pk, a.key.sk)
            cur = self._items.get(k)
            if a.cond is not None and not _eval(a.cond, cur):
                reasons.append("ConditionalCheckFailed")
                continue
            reasons.append(None)
            if isinstance(a, Check):
                continue
            staged.append((k, self._build(a, cur)))
        if any(reasons):
            raise TransactionConflict(reasons)
        for k, new in staged:
            if new is None:
                self._items.pop(k, None)
            else:
                self._items[k] = new

    @staticmethod
    def _build(a, cur: dict | None) -> dict | None:
        if isinstance(a, Delete):
            return None
        key_attrs = {"PK": a.key.pk, "SK": a.key.sk}
        if isinstance(a, Put):
            for name, v in key_attrs.items():
                if a.item.get(name, v) != v:
                    raise ValueError(f"item {name} conflicts with its key")
            new = {**copy.deepcopy(a.item), **key_attrs}
        else:
            new = copy.deepcopy(cur) if cur is not None else dict(key_attrs)
            for op in a.ops:
                if op.attr in key_attrs:
                    raise ValueError("key attributes cannot be updated")
                if isinstance(op, Set):
                    new[op.attr] = copy.deepcopy(op.value)
                elif isinstance(op, Add):
                    base = new.get(op.attr, 0)
                    if isinstance(base, bool) or not isinstance(base, (int, float)):
                        raise ValueError(f"cannot ADD to non-number attribute {op.attr!r}")
                    new[op.attr] = base + op.n
                elif isinstance(op, Remove):
                    new.pop(op.attr, None)
                else:
                    raise ValueError(f"unknown update op {op!r}")
        if _size(new) > MAX_ITEM_BYTES:
            raise ValueError("item exceeds 400 KB")
        return new
