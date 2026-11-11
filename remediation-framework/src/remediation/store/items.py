"""ItemStore: the DynamoDB-shaped key/value port (items addressed by table, PK, SK) that repositories build on.

Semantics are DynamoDB's: conditions are evaluated against the stored item (an absent item behaves as an empty one),
`Update` creates a missing item, `Put` replaces the whole item, transactions are all-or-nothing, and an item may not
exceed 400 KB. Backends raise `ValueError` for requests DynamoDB would reject as invalid (over 100 transaction actions,
two actions on one item, oversized items or transactions, bad key use, overlapping update paths, empty sets).

Consistency contract (adapters must honour it; the in-memory store can model it with `gsi_lag=True`):
  - `get(consistent=True)`, `transact_get` and base-table `query` are strongly consistent (a DynamoDB adapter must pass
    ConsistentRead=True on base-table queries, whose default is eventual). `get(consistent=False)` may be stale.
  - `query(index=...)` is EVENTUALLY consistent and cannot be made otherwise. A GSI is for discovery only: callers
    needing read-your-writes use the base table, and act on a GSI hit only through a conditional base-table write that
    re-reads the item.
  - A page may hold fewer than `limit` items (or be cut by the 1 MB page cap) and still carry `next`; `next` is set
    whenever `limit` is reached, even if nothing is left (the following page is then empty). Callers page until
    `next is None`. `count_only` counts per page, so sum `Page.count` across pages.

Filtering: DynamoDB FilterExpression is deliberately OUT of this port. Callers filter in Python after `query`, and so
must page (a filter applied to a limited page can leave it short); `count_only` counts unfiltered items. GSIs must be
created with ProjectionType=ALL: index queries return whole items.

Number contract: numbers are stored and returned as `decimal.Decimal` (ints are accepted and normalised); `float` is
rejected with TypeError, as boto3 does. NaN, Infinity, more than 38 significant digits and magnitudes outside
1E-130 .. 9.99..E+125 (either sign; also via Add) are ValueError. Compare and add on Decimal. Both backends share the
request validation below (`normalise_value`, `validate_condition`, `validate_action`), which runs over the WHOLE request
before any condition is evaluated.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

MAX_TRANSACT_ACTIONS = 100
MAX_ITEM_BYTES = 400 * 1024
MAX_TRANSACT_BYTES = 4 * 1024 * 1024
MAX_IN_VALUES = 100
MAX_TOKEN_CHARS = 36  # ClientRequestToken length limit (a uuid fits exactly); tokens are account-wide on DynamoDB
MAX_NUMBER_DIGITS = 38
MIN_NUMBER_EXPONENT = -130  # smallest magnitude 1E-130
MAX_NUMBER_EXPONENT = 125  # largest magnitude 9.99..E+125


@dataclass(frozen=True)
class ItemKey:
    table: str
    pk: str
    sk: str


# Condition nodes ------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Exists:
    attr: str


@dataclass(frozen=True)
class NotExists:
    attr: str


@dataclass(frozen=True)
class Eq:
    attr: str
    value: Any


@dataclass(frozen=True)
class Ne:
    attr: str
    value: Any


@dataclass(frozen=True)
class Lt:
    attr: str
    value: Any


@dataclass(frozen=True)
class Le:
    attr: str
    value: Any


@dataclass(frozen=True)
class Gt:
    attr: str
    value: Any


@dataclass(frozen=True)
class Ge:
    attr: str
    value: Any


@dataclass(frozen=True)
class In:
    attr: str
    values: Any


@dataclass(frozen=True)
class BeginsWith:
    attr: str
    prefix: str


@dataclass(frozen=True, init=False)
class And:
    conds: tuple

    def __init__(self, *conds):
        object.__setattr__(self, "conds", tuple(conds))


@dataclass(frozen=True, init=False)
class Or:
    conds: tuple

    def __init__(self, *conds):
        object.__setattr__(self, "conds", tuple(conds))


@dataclass(frozen=True)
class Not:
    cond: Any


Condition = (
    Exists | NotExists | Eq | Ne | Lt | Le | Gt | Ge | In | BeginsWith | And | Or | Not
)


# Update operations ----------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Set:
    attr: str
    value: Any


@dataclass(frozen=True)
class Add:
    """Numeric add (a missing attribute counts as 0); negative `n` subtracts."""

    attr: str
    n: int | Decimal


@dataclass(frozen=True)
class Remove:
    attr: str


# Actions ---------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Put:
    key: ItemKey
    item: dict
    cond: Condition | None = None


@dataclass(frozen=True)
class Update:
    key: ItemKey
    ops: list
    cond: Condition | None = None


@dataclass(frozen=True)
class Delete:
    key: ItemKey
    cond: Condition | None = None


@dataclass(frozen=True)
class Check:
    key: ItemKey
    cond: Condition


Action = Put | Update | Delete | Check


@dataclass
class Page:
    items: list[dict]
    next: dict | None = None  # pass back as `start` to continue; None when exhausted
    count: int = 0  # items matched in this page (the only populated field when count_only=True)

    def __post_init__(self):
        if not self.count:
            self.count = len(self.items)


class ItemStore(Protocol):
    def get(self, key: ItemKey, consistent: bool = True) -> dict | None: ...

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
    ) -> Page: ...

    def write(self, action: Put | Update | Delete) -> None:
        """Single conditional write; raises ConditionFailed."""

    def transact(self, actions: list, token: str | None = None) -> None:
        """All-or-nothing; raises TransactionConflict(reasons) or ValueError. `token` makes a retry idempotent."""

    def transact_get(self, keys: list[ItemKey]) -> list[dict | None]:
        """Strongly consistent snapshot read of up to 100 distinct keys, results in request order."""


# Request validation shared by every backend ------------------------------------------------------------------------
def _significant_digits(v: Decimal) -> int:
    """Digits of the coefficient without trailing zeros (10**38 has one significant digit). Not `normalize()`: that
    rounds to the context precision (28 by default)."""
    digits = v.as_tuple().digits
    n = len(digits)
    while n and digits[n - 1] == 0:
        n -= 1
    return n


def normalise_value(v):
    """The stored form of a value: ints -> Decimal; float rejected (TypeError, as boto3); NaN/Infinity, over 38 digits,
    out-of-range magnitudes and empty sets rejected (ValueError, as DynamoDB). Recurses into lists, maps and sets."""
    if isinstance(v, bool) or v is None or isinstance(v, (str, bytes)):
        return v
    if isinstance(v, int):
        v = Decimal(v)
    if isinstance(v, Decimal):
        if not v.is_finite():
            raise ValueError("NaN and Infinity are not valid numbers")
        if _significant_digits(v) > MAX_NUMBER_DIGITS:
            raise ValueError(f"numbers carry at most {MAX_NUMBER_DIGITS} significant digits")
        if v and not MIN_NUMBER_EXPONENT <= v.adjusted() <= MAX_NUMBER_EXPONENT:
            raise ValueError("number magnitude outside 1E-130 .. 9.99E+125")
        return v
    if isinstance(v, float):
        raise TypeError("Float types are not supported. Use Decimal types instead.")
    if isinstance(v, (set, frozenset)):
        if not v:
            raise ValueError("empty sets are not allowed")
        return type(v)(normalise_value(x) for x in v)
    if isinstance(v, list):
        return [normalise_value(x) for x in v]
    if isinstance(v, dict):
        return {k: normalise_value(x) for k, x in v.items()}
    raise TypeError(f"unsupported attribute value {type(v).__name__}")


def validate_condition(cond) -> None:
    """Check the WHOLE condition tree (no short-circuit) so a bad request fails whatever the data says."""
    if cond is None:
        return
    if isinstance(cond, (And, Or)):
        if not cond.conds:
            raise ValueError("AND/OR needs at least one condition")
        for c in cond.conds:
            validate_condition(c)
    elif isinstance(cond, Not):
        validate_condition(cond.cond)
    elif isinstance(cond, In):
        if not cond.values:
            raise ValueError("IN needs at least one value")
        if len(cond.values) > MAX_IN_VALUES:
            raise ValueError(f"at most {MAX_IN_VALUES} IN values")
        for x in cond.values:
            normalise_value(x)
    elif isinstance(cond, (Eq, Ne, Lt, Le, Gt, Ge)):
        normalise_value(cond.value)
    elif not isinstance(cond, (Exists, NotExists, BeginsWith)):
        raise ValueError(f"unknown condition {cond!r}")


def validate_index_attr(attr: str, value, index_attrs) -> None:
    """GSI key attributes (any name in `index_attrs` pairs) must be non-empty strings."""
    for pair in index_attrs:
        if attr in pair and (not isinstance(value, str) or not value):
            raise ValueError(f"index key attribute {attr!r} must be a non-empty string")


def validate_action(a, index_attrs=()) -> None:
    """Every data-independent check on one action (keys, condition tree, values, update paths, GSI key types).
    `index_attrs` is an iterable of (pk_attr, sk_attr) pairs. Item size is checked by the backend."""
    if not isinstance(a, (Put, Update, Delete, Check)):
        raise ValueError(f"unknown action {a!r}")
    if not a.key.pk or not a.key.sk:
        raise ValueError("key attributes must be non-empty strings")
    validate_condition(a.cond)
    if isinstance(a, Put):
        for name, v in (("PK", a.key.pk), ("SK", a.key.sk)):
            if a.item.get(name, v) != v:
                raise ValueError(f"item {name} conflicts with its key")
        for attr, v in normalise_value(a.item).items():
            validate_index_attr(attr, v, index_attrs)
    elif isinstance(a, Update):
        attrs = [op.attr for op in a.ops]
        if not attrs:
            raise ValueError("an update needs at least one operation")
        if len(set(attrs)) != len(attrs):
            raise ValueError("two update operations touch the same attribute (overlapping document paths)")
        for op in a.ops:
            if op.attr in ("PK", "SK"):
                raise ValueError("key attributes cannot be updated")
            if isinstance(op, Set):
                validate_index_attr(op.attr, normalise_value(op.value), index_attrs)
            elif isinstance(op, Add):
                n = normalise_value(op.n)
                if isinstance(n, bool) or not isinstance(n, Decimal):
                    raise TypeError("ADD takes a number")
                validate_index_attr(op.attr, n, index_attrs)
            elif not isinstance(op, Remove):
                raise ValueError(f"unknown update op {op!r}")


def validate_token(token: str | None) -> None:
    if token is not None and not 1 <= len(token) <= MAX_TOKEN_CHARS:
        raise ValueError(f"a transaction token is 1 to {MAX_TOKEN_CHARS} characters")
