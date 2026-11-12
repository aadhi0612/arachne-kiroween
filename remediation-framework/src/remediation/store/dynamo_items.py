"""DynamoDB ItemStore: the items.py port on a low-level boto3 DynamoDB client.

Logical tables map to `arachne-<env>-<logical>` (schema.TABLES). Every request is validated in full on the client
before it is sent (items.validate_action), so invalid requests fail the same way as on the in-memory engine whatever
the data says. Condition and update nodes become expression strings with `#nN` name and `:vN` value placeholders, so
reserved words and attribute names containing `.`, `#` or `:` are always safe. Errors map to the port's:
ConditionalCheckFailedException -> ConditionFailed, TransactionCanceledException -> TransactionConflict(reasons),
IdempotentParameterMismatchException -> IdempotentParameterMismatch, ValidationException -> ValueError.
Throttling (ProvisionedThroughputExceededException, RequestLimitExceeded, ThrottlingException, or a transaction cancelled
only for throttling) is retried in the adapter with capped exponential backoff and full jitter, `max_attempts` calls in
all, then raised as the port's retryable `Throttled` (a `Busy`). Every throttled request was not applied, so the retry
is safe; a transaction retry reuses its ClientRequestToken. TransactionInProgressException (that token's transaction is
still being applied) takes the same path: resending the same token is idempotent.
"""
from __future__ import annotations

import random
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from remediation.store.errors import ConditionFailed, IdempotentParameterMismatch, Throttled, TransactionConflict
from remediation.store.items import (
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
    normalise_value,
    validate_action,
    validate_token,
)
from remediation.store.schema import TABLES, gsi_attrs, table_name

_COMPARE = {Eq: "=", Ne: "<>", Lt: "<", Le: "<=", Gt: ">", Ge: ">="}
# TransactionInProgressException: the same ClientRequestToken is still being applied; resending it after a backoff
# is safe (the token makes it idempotent), so it is retried like throttling and ends as Throttled (a Busy)
_THROTTLE_CODES = frozenset({"ProvisionedThroughputExceededException", "RequestLimitExceeded", "ThrottlingException",
                             "TransactionInProgressException"})
_THROTTLE_REASONS = frozenset({"ThrottlingError", "ProvisionedThroughputExceeded"})
_ACTIONS = (Put, Update, Delete, Check)


def _av(v) -> dict:
    """Python value (already normalised) -> DynamoDB AttributeValue. Sets and map keys are emitted in sorted order so
    the same logical request always serialises identically (ClientRequestToken replays compare request parameters)."""
    if v is None:
        return {"NULL": True}
    if isinstance(v, bool):
        return {"BOOL": v}
    if isinstance(v, str):
        return {"S": v}
    if isinstance(v, (bytes, bytearray)):
        return {"B": bytes(v)}
    if isinstance(v, Decimal):
        return {"N": str(v)}
    if isinstance(v, list):
        return {"L": [_av(x) for x in v]}
    if isinstance(v, dict):
        return {"M": {k: _av(v[k]) for k in sorted(v)}}
    if isinstance(v, (set, frozenset)):
        if all(isinstance(x, str) for x in v):
            return {"SS": sorted(v)}
        if all(isinstance(x, Decimal) and not isinstance(x, bool) for x in v):
            return {"NS": [str(x) for x in sorted(v)]}
        if all(isinstance(x, bytes) for x in v):
            return {"BS": sorted(v)}
        raise TypeError("a set must hold only strings, only numbers or only bytes")
    raise TypeError(f"unsupported attribute value {type(v).__name__}")


def _py(av: dict):
    """DynamoDB AttributeValue -> Python value (numbers as Decimal, binary as bytes)."""
    (tag, v), = av.items()
    if tag == "S":
        return v
    if tag == "N":
        return Decimal(v)
    if tag == "B":
        return bytes(v)
    if tag == "BOOL":
        return v
    if tag == "NULL":
        return None
    if tag == "L":
        return [_py(x) for x in v]
    if tag == "M":
        return {k: _py(x) for k, x in v.items()}
    if tag == "SS":
        return set(v)
    if tag == "NS":
        return {Decimal(x) for x in v}
    if tag == "BS":
        return {bytes(x) for x in v}
    raise ValueError(f"unknown attribute type {tag!r}")


def _item(raw: dict | None) -> dict | None:
    return None if raw is None else {k: _py(v) for k, v in raw.items()}


def _key(k: ItemKey) -> dict:
    return {"PK": {"S": k.pk}, "SK": {"S": k.sk}}


class _Expr:
    """Collects `#nN` / `:vN` placeholders for one request's expressions."""

    def __init__(self):
        self.names: dict[str, str] = {}
        self.values: dict[str, dict] = {}

    def name(self, attr: str) -> str:
        for placeholder, a in self.names.items():
            if a == attr:
                return placeholder
        placeholder = f"#n{len(self.names)}"
        self.names[placeholder] = attr
        return placeholder

    def value(self, v) -> str:
        placeholder = f":v{len(self.values)}"
        self.values[placeholder] = _av(normalise_value(v))
        return placeholder

    def cond(self, c) -> str:
        if isinstance(c, Exists):
            return f"attribute_exists({self.name(c.attr)})"
        if isinstance(c, NotExists):
            return f"attribute_not_exists({self.name(c.attr)})"
        if type(c) in _COMPARE:
            return f"{self.name(c.attr)} {_COMPARE[type(c)]} {self.value(c.value)}"
        if isinstance(c, In):
            return f"{self.name(c.attr)} IN ({', '.join(self.value(x) for x in c.values)})"
        if isinstance(c, BeginsWith):
            return f"begins_with({self.name(c.attr)}, {self.value(c.prefix)})"
        if isinstance(c, (And, Or)):
            return f" {'AND' if isinstance(c, And) else 'OR'} ".join(f"({self.cond(x)})" for x in c.conds)
        if isinstance(c, Not):
            return f"NOT ({self.cond(c.cond)})"
        raise ValueError(f"unknown condition {c!r}")

    def update(self, ops: list) -> str:
        sets = [f"{self.name(o.attr)} = {self.value(o.value)}" for o in ops if isinstance(o, Set)]
        adds = [f"{self.name(o.attr)} {self.value(o.n)}" for o in ops if isinstance(o, Add)]
        removes = [self.name(o.attr) for o in ops if isinstance(o, Remove)]
        clauses = [("SET", sets), ("ADD", adds), ("REMOVE", removes)]
        return " ".join(f"{verb} {', '.join(parts)}" for verb, parts in clauses if parts)

    def attach(self, req: dict) -> dict:
        if self.names:
            req["ExpressionAttributeNames"] = self.names
        if self.values:
            req["ExpressionAttributeValues"] = self.values
        return req


def _error_code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def _throttled(e: ClientError) -> bool:
    code = _error_code(e)
    if code in _THROTTLE_CODES:
        return True
    if code == "TransactionCanceledException":
        reasons = {r.get("Code") for r in e.response.get("CancellationReasons", [])} - {None, "None"}
        return bool(reasons) and reasons <= _THROTTLE_REASONS
    return False


def _translate(e: ClientError) -> Exception:
    code = _error_code(e)
    if code == "ConditionalCheckFailedException":
        return ConditionFailed("condition failed")
    if code == "TransactionCanceledException":
        reasons = [None if r.get("Code") in (None, "None") else r["Code"] for r in e.response.get("CancellationReasons", [])]
        if "ValidationError" in reasons:
            return ValueError(f"transaction rejected as invalid: {reasons}")
        return TransactionConflict(reasons)
    if code == "IdempotentParameterMismatchException":
        return IdempotentParameterMismatch("transaction token reused with different actions")
    if code == "ValidationException":
        return ValueError(e.response.get("Error", {}).get("Message", "invalid request"))
    return e


class DynamoItemStore:
    """ItemStore on DynamoDB. `client` is a low-level boto3 DynamoDB client; `env` selects `arachne-<env>-*` tables.
    `max_attempts` bounds the calls made for one throttled request; backoff before retry n (1-based) is uniform in
    [0, min(backoff_cap_s, backoff_base_s * 2**n)]. `sleep` is injectable for tests."""

    def __init__(
        self,
        client,
        env: str,
        *,
        max_attempts: int = 4,
        backoff_base_s: float = 0.05,
        backoff_cap_s: float = 1.0,
        sleep=time.sleep,
    ):
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self._c = client
        self._env = env
        self._max_attempts = max_attempts
        self._backoff = (backoff_base_s, backoff_cap_s)
        self._sleep = sleep
        self._rng = random.SystemRandom()

    def _table(self, logical: str) -> str:
        return table_name(self._env, logical)

    def _validate(self, a) -> None:
        if a.key.table not in TABLES:
            raise ValueError(f"unknown table {a.key.table!r}")
        validate_action(a, [gsi_attrs(g) for g in TABLES[a.key.table].gsis])

    def _call(self, fn, **req):
        for attempt in range(1, self._max_attempts + 1):
            try:
                return fn(**req)
            except ClientError as e:
                if _throttled(e):
                    if attempt == self._max_attempts:
                        raise Throttled(1) from None
                    base, cap = self._backoff
                    self._sleep(self._rng.uniform(0, min(cap, base * 2**attempt)))
                    continue
                err = _translate(e)
                if err is e:
                    raise
                raise err from None
        raise AssertionError("unreachable")  # pragma: no cover

    # request builders -------------------------------------------------------------------------------------------
    def _request(self, a) -> tuple[str, dict]:
        """(transaction verb, request) for one validated action; the request also suits the single-item API."""
        x = _Expr()
        req: dict = {"TableName": self._table(a.key.table)}
        if isinstance(a, Put):
            req["Item"] = {k: _av(v) for k, v in sorted(normalise_value({**a.item, "PK": a.key.pk, "SK": a.key.sk}).items())}
            verb = "Put"
        else:
            req["Key"] = _key(a.key)
            verb = {Update: "Update", Delete: "Delete", Check: "ConditionCheck"}[type(a)]
            if isinstance(a, Update):
                req["UpdateExpression"] = x.update(a.ops)
        if a.cond is not None:
            req["ConditionExpression"] = x.cond(a.cond)
        return verb, x.attach(req)

    # reads --------------------------------------------------------------------------------------------------------
    def get(self, key: ItemKey, consistent: bool = True) -> dict | None:
        resp = self._call(self._c.get_item, TableName=self._table(key.table), Key=_key(key), ConsistentRead=consistent)
        return _item(resp.get("Item"))

    def transact_get(self, keys: list[ItemKey]) -> list[dict | None]:
        if len(keys) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} keys")
        if len({(k.table, k.pk, k.sk) for k in keys}) != len(keys):
            raise ValueError("two keys target the same item")
        if not keys:
            return []
        items = [{"Get": {"TableName": self._table(k.table), "Key": _key(k)}} for k in keys]
        resp = self._call(self._c.transact_get_items, TransactItems=items)
        return [_item(r.get("Item")) for r in resp["Responses"]]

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
        if table not in TABLES:
            raise ValueError(f"unknown table {table!r}")
        if sum(c is not None for c in (sk_prefix, sk_lt, sk_le, sk_between)) > 1:
            raise ValueError("at most one sort-key condition")
        if index is not None and index not in TABLES[table].gsis:
            raise ValueError(f"unknown index {index!r}")
        if not pk:
            raise ValueError("partition key must be non-empty")
        if limit is not None and limit < 1:
            raise ValueError("limit must be positive")
        if sk_between is not None and sk_between[0].encode("utf-8") > sk_between[1].encode("utf-8"):
            raise ValueError("sk_between low bound is greater than high bound")
        pk_attr, sk_attr = gsi_attrs(index) if index else ("PK", "SK")
        if start is not None and not {"PK", "SK", pk_attr, sk_attr} <= set(start):
            raise ValueError("malformed start key")
        if start is not None and start[pk_attr] != pk:
            raise ValueError("start key belongs to another partition")

        x = _Expr()
        cond = f"{x.name(pk_attr)} = {x.value(pk)}"
        if sk_prefix is not None:
            cond += f" AND begins_with({x.name(sk_attr)}, {x.value(sk_prefix)})"
        elif sk_lt is not None:
            cond += f" AND {x.name(sk_attr)} < {x.value(sk_lt)}"
        elif sk_le is not None:
            cond += f" AND {x.name(sk_attr)} <= {x.value(sk_le)}"
        elif sk_between is not None:
            cond += f" AND {x.name(sk_attr)} BETWEEN {x.value(sk_between[0])} AND {x.value(sk_between[1])}"
        req: dict = {"TableName": self._table(table), "KeyConditionExpression": cond, "ScanIndexForward": forward}
        if index is None:
            req["ConsistentRead"] = True  # the port promises read-your-writes on the base table; GSIs cannot offer it
        else:
            req["IndexName"] = index
        if limit is not None:
            req["Limit"] = limit
        if start is not None:
            req["ExclusiveStartKey"] = {k: _av(v) for k, v in start.items()}
        if count_only:
            req["Select"] = "COUNT"
        resp = self._call(self._c.query, **x.attach(req))
        nxt = _item(resp.get("LastEvaluatedKey"))
        if count_only:
            return Page([], nxt, count=resp.get("Count", 0))
        return Page([_item(i) for i in resp.get("Items", [])], nxt)

    # writes -------------------------------------------------------------------------------------------------------
    def write(self, action) -> None:
        if not isinstance(action, (Put, Update, Delete)):
            raise ValueError("write() takes Put, Update or Delete")
        self._validate(action)
        verb, req = self._request(action)
        fn = {"Put": self._c.put_item, "Update": self._c.update_item, "Delete": self._c.delete_item}[verb]
        self._call(fn, **req)

    def transact(self, actions: list, token: str | None = None) -> None:
        if any(not isinstance(a, _ACTIONS) for a in actions):
            raise ValueError("a transaction takes only Put, Update, Delete and Check actions")
        if not actions:
            raise ValueError("a transaction needs at least one action")
        if len(actions) > MAX_TRANSACT_ACTIONS:
            raise ValueError(f"at most {MAX_TRANSACT_ACTIONS} actions per transaction")
        if len({(a.key.table, a.key.pk, a.key.sk) for a in actions}) != len(actions):
            # checked here: DynamoDB Local evaluates conditions before its own duplicate-item check
            raise ValueError("two actions target the same item")
        for a in actions:
            self._validate(a)
        validate_token(token)
        items = [dict([self._request(a)]) for a in actions]
        req: dict = {"TransactItems": items}
        if token is not None:
            req["ClientRequestToken"] = token
        self._call(self._c.transact_write_items, **req)
