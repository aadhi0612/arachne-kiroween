"""In-memory ItemStore: one global lock, DynamoDB semantics (see items.py). Test double and local-dev backend."""
from __future__ import annotations

import copy
import dataclasses
import json
import threading
import time
from collections.abc import Callable
from decimal import Decimal, Inexact, localcontext

from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, TransactionConflict
from remediation.store.items import (
    MAX_ITEM_BYTES,
    MAX_TRANSACT_BYTES,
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
MAX_IN_VALUES = 100
MAX_NUMBER_DIGITS = 38
_OPS = ("get", "query", "write", "transact", "transact_get")
_MISSING = object()


def _norm(v):
    """Normalise a value to the stored form: ints -> Decimal; float rejected (as boto3); empty sets rejected."""
    if isinstance(v, bool) or v is None or isinstance(v, (str, bytes)):
        return v
    if isinstance(v, int):
        v = Decimal(v)
    if isinstance(v, Decimal):
        if not v.is_finite():
            raise ValueError("NaN and Infinity are not valid numbers")
        if len(v.as_tuple().digits) > MAX_NUMBER_DIGITS:
            raise ValueError(f"numbers carry at most {MAX_NUMBER_DIGITS} significant digits")
        return v
    if isinstance(v, float):
        raise TypeError("Float types are not supported. Use Decimal types instead.")
    if isinstance(v, (set, frozenset)):
        if not v:
            raise ValueError("empty sets are not allowed")
        return type(v)(_norm(x) for x in v)
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items()}
    raise TypeError(f"unsupported attribute value {type(v).__name__}")


def _canon(v):
    """Deterministic JSON-able form of an action tree, for the transaction token fingerprint."""
    if dataclasses.is_dataclass(v) and not isinstance(v, type):
        return {"_": type(v).__name__, **{f.name: _canon(getattr(v, f.name)) for f in dataclasses.fields(v)}}
    if isinstance(v, (set, frozenset)):
        return {"_set": sorted(json.dumps(_canon(x), sort_keys=True) for x in v)}
    if isinstance(v, dict):
        return {str(k): _canon(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_canon(x) for x in v]
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, (int, Decimal)):
        return {"_n": str(Decimal(v).normalize())}
    if isinstance(v, bytes):
        return {"_b": v.hex()}
    return repr(v)


def _bytes(v: str) -> bytes:
    return v.encode("utf-8")  # DynamoDB orders string keys by UTF-8 bytes, which differs from str order for non-BMP


def _comparable(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if isinstance(a, Decimal) and isinstance(b, Decimal):
        return True
    return type(a) is type(b) and isinstance(a, (str, bytes))


def _cmp(a, b):
    """Ordering key for two comparable values (strings by UTF-8 bytes)."""
    return (_bytes(a), _bytes(b)) if isinstance(a, str) else (a, b)


def _validate_cond(cond) -> None:
    """Check the WHOLE condition tree (no short-circuit) so a bad request fails whatever the data says."""
    if cond is None:
        return
    if isinstance(cond, (And, Or)):
        for c in cond.conds:
            _validate_cond(c)
    elif isinstance(cond, Not):
        _validate_cond(cond.cond)
    elif isinstance(cond, In):
        if len(cond.values) > MAX_IN_VALUES:
            raise ValueError(f"at most {MAX_IN_VALUES} IN values")
        for x in cond.values:
            _norm(x)
    elif hasattr(cond, "value"):
        _norm(cond.value)
    elif not isinstance(cond, (Exists, NotExists, BeginsWith)):
        raise ValueError(f"unknown condition {cond!r}")


def _eval(cond, item: dict | None) -> bool:
    it = item or {}
    if hasattr(cond, "value"):
        cond = dataclasses.replace(cond, value=_norm(cond.value))
    elif isinstance(cond, In):
        if len(cond.values) > MAX_IN_VALUES:
            raise ValueError(f"at most {MAX_IN_VALUES} IN values")
        cond = In(cond.attr, [_norm(x) for x in cond.values])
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
    return len(json.dumps(item, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8"))


class MemoryItemStore:
    """`index_attrs` maps a GSI name to its [partition attr, sort attr], e.g. {"GSI1": ["GSI1PK", "GSI1SK"]}.

    A GSI is sparse: an item is indexed only when it has both attributes (both non-empty strings). Options that make
    the fake stricter than a naive map, so code written against it survives on AWS:
      - `gsi_lag=True`: index queries read a snapshot refreshed only by `flush_indexes()` (GSIs are eventually
        consistent; base-table reads always see the latest write).
      - `max_page_items=n`: no page ever holds more than n items; `next` is returned whenever more remain.
    Expired TTL items are never removed automatically (DynamoDB deletes them lazily, so readers must compare
    timestamps themselves); `purge_expired(now)` simulates the sweep having run. `fail_next` injects faults.
    """

    def __init__(
        self,
        index_attrs: dict[str, list[str]] | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        gsi_lag: bool = False,
        max_page_items: int | None = None,
    ):
        self._indexes = {n: (a[0], a[1]) for n, a in (index_attrs or {}).items()}
        self._items: dict[tuple[str, str, str], dict] = {}
        self._tokens: dict[str, tuple[float, str]] = {}
        self._lock = threading.RLock()
        self._clock = clock
        self._gsi_lag = gsi_lag
        self._index_view: dict[tuple[str, str, str], dict] = {}
        self._max_page = max_page_items
        self._faults: list[tuple[str, BaseException, bool]] = []

    # test hooks ---------------------------------------------------------------------------------------------------
    def flush_indexes(self) -> None:
        """Make every write so far visible to index queries (a no-op unless gsi_lag=True)."""
        with self._lock:
            self._index_view = copy.deepcopy(self._items)

    def purge_expired(self, now: float, attr: str = "ttl") -> None:
        """Delete items whose numeric `attr` (epoch seconds) is <= now, as DynamoDB's TTL sweep eventually does."""
        with self._lock:
            dead = [k for k, i in self._items.items() if isinstance(i.get(attr), Decimal) and i[attr] <= now]
            for k in dead:
                del self._items[k]

    def fail_next(self, op: str, exc: BaseException, after: bool = False) -> None:
        """Make the next call to `op` raise `exc`. With after=True the call is applied first and the response is
        then 'lost' (the exception is raised after the commit), for crash/retry tests. Faults queue in order."""
        if op not in _OPS:
            raise ValueError(f"unknown operation {op!r}; one of {_OPS}")
        with self._lock:
            self._faults.append((op, exc, after))

    def _fault(self, op: str, after: bool) -> None:
        for i, (o, exc, a) in enumerate(self._faults):
            if o == op and a == after:
                del self._faults[i]
                raise exc

    def _guarded(self, op: str, fn):
        with self._lock:
            self._fault(op, False)
            result = fn()
            self._fault(op, True)
            return result

    # reads --------------------------------------------------------------------------------------------------------
    def get(self, key: ItemKey, consistent: bool = True) -> dict | None:
        return self._guarded("get", lambda: copy.deepcopy(self._items.get((key.table, key.pk, key.sk))))

    def transact_get(self, keys: list[ItemKey]) -> list[dict | None]:
        self._check_distinct(keys, "keys")
        return self._guarded(
            "transact_get", lambda: [copy.deepcopy(self._items.get((k.table, k.pk, k.sk))) for k in keys]
        )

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
        if not pk:
            raise ValueError("partition key must be non-empty")
        if limit is not None and limit < 1:
            raise ValueError("limit must be positive")
        if sk_between is not None and _bytes(sk_between[0]) > _bytes(sk_between[1]):
            raise ValueError("sk_between low bound is greater than high bound")
        pk_attr, sk_attr = self._indexes[index] if index else ("PK", "SK")
        if start is not None and not {"PK", "SK", pk_attr, sk_attr} <= set(start):
            raise ValueError("malformed start key")
        if start is not None and start[pk_attr] != pk:
            raise ValueError("start key belongs to another partition")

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

        def run() -> Page:
            source = self._index_view if (index and self._gsi_lag) else self._items
            rows = [
                i
                for (t, _p, _s), i in source.items()
                if t == table and i.get(pk_attr) == pk and isinstance(i.get(sk_attr), str) and matches_sk(i[sk_attr])
            ]
            rows.sort(key=order, reverse=not forward)
            if start is not None:
                mark = order(start)
                rows = [r for r in rows if (order(r) > mark if forward else order(r) < mark)]
            cap = min(x for x in (limit, self._max_page) if x is not None) if (limit or self._max_page) else None
            truncated = cap is not None and len(rows) > cap
            if cap is not None:
                rows = rows[:cap]
            reached = limit is not None and len(rows) >= limit  # DynamoDB returns a key whenever Limit is reached
            nxt = None
            if rows and (truncated or reached):
                last = rows[-1]
                nxt = {k: last[k] for k in ("PK", "SK", pk_attr, sk_attr)}
            if count_only:
                return Page([], nxt, count=len(rows))
            return Page(copy.deepcopy(rows), nxt)

        return self._guarded("query", run)

    # writes -------------------------------------------------------------------------------------------------------
    def write(self, action) -> None:
        if isinstance(action, Check) or not isinstance(action, (Put, Update, Delete)):
            raise ValueError("write() takes Put, Update or Delete")

        def run() -> None:
            try:
                self._apply_all([action])
            except TransactionConflict as e:
                raise ConditionFailed("condition failed") from e

        self._guarded("write", run)

    def transact(self, actions: list, token: str | None = None) -> None:
        if not actions:
            raise ValueError("a transaction needs at least one action")
        if len(actions) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} actions per transaction")
        self._check_distinct([a.key for a in actions], "actions")
        fingerprint = json.dumps(_canon(actions), sort_keys=True)

        def run() -> None:
            now = self._clock()
            self._tokens = {t: v for t, v in self._tokens.items() if now - v[0] < TOKEN_TTL_S}
            if token is not None and token in self._tokens:
                if self._tokens[token][1] != fingerprint:
                    raise IdempotentParameterMismatch(f"token {token!r} reused with different actions")
                return
            self._apply_all(actions, byte_cap=MAX_TRANSACT_BYTES)
            if token is not None:
                self._tokens[token] = (now, fingerprint)

        self._guarded("transact", run)

    # internals ----------------------------------------------------------------------------------------------------
    @staticmethod
    def _check_distinct(keys: list[ItemKey], what: str) -> None:
        if len(keys) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} {what}")
        seen = {(k.table, k.pk, k.sk) for k in keys}
        if len(seen) != len(keys):
            raise ValueError(f"two {what} target the same item")

    def _apply_all(self, actions: list, byte_cap: int | None = None) -> None:
        """Evaluate every condition, build every new item, then commit: nothing is applied unless all succeed."""
        reasons: list[str | None] = []
        staged: list[tuple[tuple[str, str, str], dict | None]] = []
        total = 0
        for a in actions:  # validate every action and condition tree before evaluating anything
            self._validate(a)
        for a in actions:
            k = (a.key.table, a.key.pk, a.key.sk)
            cur = self._items.get(k)
            if a.cond is not None and not _eval(a.cond, cur):
                reasons.append("ConditionalCheckFailed")
                continue
            reasons.append(None)
            if isinstance(a, Check):
                total += _size(cur) if cur else 0
                continue
            new = self._build(a, cur)
            total += _size(new) if new is not None else (_size(cur) if cur else 0)
            staged.append((k, new))
        if byte_cap is not None and total > byte_cap:
            raise ValueError("transaction items exceed 4 MB")
        if any(reasons):
            raise TransactionConflict(reasons)
        for k, new in staged:
            if new is None:
                self._items.pop(k, None)
            else:
                self._items[k] = new

    def _validate(self, a) -> None:
        if not a.key.pk or not a.key.sk:
            raise ValueError("key attributes must be non-empty strings")
        _validate_cond(a.cond)
        if isinstance(a, Put):
            self._build(a, None)  # all Put checks are data-independent
        elif isinstance(a, Update):
            attrs = [op.attr for op in a.ops]
            if len(set(attrs)) != len(attrs):
                raise ValueError("two update operations touch the same attribute (overlapping document paths)")
            for op in a.ops:
                if op.attr in ("PK", "SK"):
                    raise ValueError("key attributes cannot be updated")
                if isinstance(op, Set):
                    self._check_index_attr(op.attr, _norm(op.value))
                elif isinstance(op, Add):
                    n = _norm(op.n)
                    if isinstance(n, bool) or not isinstance(n, Decimal):
                        raise TypeError("ADD takes a number")
                elif not isinstance(op, Remove):
                    raise ValueError(f"unknown update op {op!r}")

    def _check_index_attr(self, attr: str, value) -> None:
        for pk_attr, sk_attr in self._indexes.values():
            if attr in (pk_attr, sk_attr) and (not isinstance(value, str) or not value):
                raise ValueError(f"index key attribute {attr!r} must be a non-empty string")

    def _build(self, a, cur: dict | None) -> dict | None:
        if isinstance(a, Delete):
            return None
        key_attrs = {"PK": a.key.pk, "SK": a.key.sk}
        if isinstance(a, Put):
            for name, v in key_attrs.items():
                if a.item.get(name, v) != v:
                    raise ValueError(f"item {name} conflicts with its key")
            new = {**_norm(a.item), **key_attrs}
        else:
            attrs = [op.attr for op in a.ops]
            if len(set(attrs)) != len(attrs):
                raise ValueError("two update operations touch the same attribute (overlapping document paths)")
            new = copy.deepcopy(cur) if cur is not None else dict(key_attrs)
            for op in a.ops:
                if op.attr in key_attrs:
                    raise ValueError("key attributes cannot be updated")
                if isinstance(op, Set):
                    new[op.attr] = _norm(op.value)
                elif isinstance(op, Add):
                    n = _norm(op.n)
                    base = new.get(op.attr, Decimal(0))
                    if isinstance(n, bool) or not isinstance(n, Decimal):
                        raise TypeError("ADD takes a number")
                    if isinstance(base, bool) or not isinstance(base, Decimal):
                        raise ValueError(f"cannot ADD to non-number attribute {op.attr!r}")
                    with localcontext() as ctx:
                        ctx.prec = MAX_NUMBER_DIGITS
                        ctx.traps[Inexact] = True  # overflow past 38 digits is an error, not silent rounding
                        try:
                            new[op.attr] = base + n
                        except ArithmeticError as e:
                            raise ValueError("number exceeds 38 significant digits") from e
                elif isinstance(op, Remove):
                    new.pop(op.attr, None)
                else:
                    raise ValueError(f"unknown update op {op!r}")
        for pk_attr, sk_attr in self._indexes.values():
            for attr in (pk_attr, sk_attr):
                if attr in new and (not isinstance(new[attr], str) or not new[attr]):
                    raise ValueError(f"index key attribute {attr!r} must be a non-empty string")
        if _size(new) > MAX_ITEM_BYTES:
            raise ValueError("item exceeds 400 KB")
        return new
