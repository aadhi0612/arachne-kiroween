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
rejected with TypeError, as boto3 does. NaN, Infinity and more than 38 significant digits (also via Add) are ValueError. Compare and add on Decimal.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Protocol

MAX_TRANSACT_ACTIONS = 100
MAX_ITEM_BYTES = 400 * 1024
MAX_TRANSACT_BYTES = 4 * 1024 * 1024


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
