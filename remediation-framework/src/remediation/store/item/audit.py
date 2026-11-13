"""AuditLog on the ItemStore (spec 1.2 `audit` table, 2.7): one hash chain per tenant (`T#t`), per person (`A#a`) and
one system chain (`SYS`), each with its own head item, so an append touches one head instead of a global lock.

Append (optimistic, one transaction): read `CH#<chain>/HEAD` (`seq`, `hash`), then
  - update the head with condition `seq = read_seq` (or `seq` absent for a new chain),
  - Put the entry `E#<seq+1>` with condition `attribute_not_exists` (an entry is never overwritten),
  - on a chain's first entry, Put its registry item `CHAINS/CH#<chain>` (so `chains()` needs no scan).
A lost race (head moved) is re-read and retried, jittered, up to RETRY_BUDGET times, then Busy. If the head condition
held but the entry already existed, the head was rolled back under live entries: ChainCorrupt, never an overwrite.

Hash (spec 2.7, `audit_hash`): sha256 over an unambiguous length-prefixed encoding of
(HASH_VERSION, chain, seq, prev, tenant, actor, action, resource, canonical_json(detail), ts): each field is
`<UTF-8 byte length in ASCII decimal>:<bytes>,` and an absent (None) tenant/resource is the single byte `~`, so no
change of field boundaries, position or chain keeps the hash. The stored `detail` is the canonical JSON string that was
hashed (DynamoDB rejects floats and would return ints as Decimal, so a native map could
not be re-hashed exactly); readers get it parsed. A detail over DETAIL_MAX_BYTES is replaced by
`{"truncated": true, "bytes": n, "sha256": <of the full JSON>}` rather than refusing the audit (no BlobStore: entries
stay small, and a verify never depends on S3).

Two surfaces: `ItemAuditLog` is the scoped port (`Repos.audit`); `AuditSink` is the unscoped callable with the legacy
`db.audit(tenant_id, actor, action, resource=None, detail=None)` shape for repositories that already checked scope.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import time
from collections.abc import Callable
from decimal import Decimal

from remediation.store import keys
from remediation.store.errors import Busy, IdempotentParameterMismatch, ScopeViolation, StoreError, TransactionConflict
from remediation.store.item.accounts import iso
from remediation.store.items import Eq, ItemStore, NotExists, Put, Set, Update
from remediation.store.scopes import PersonScope, Scope, SystemScope, TenantScope, require_system

UTC = dt.timezone.utc
GENESIS = "0" * 64
SYSTEM_CHAIN = "SYS"
RETRY_BUDGET = 25
DETAIL_MAX_BYTES = 64_000
_rng = random.SystemRandom()


class ChainCorrupt(StoreError):
    """The head says the next entry is free but it already exists: the chain was rewritten outside the port."""


def _check_id(v) -> str:
    if not isinstance(v, str) or not v or "#" in v:
        raise ValueError("chain ids must be non-empty strings without '#'")
    return v


def chain_for(tenant_id: str | None, account_id: str | None) -> str:
    """`T#t` for a tenant event, else `A#a` for a person event, else `SYS`."""
    if tenant_id is not None:
        return f"T#{_check_id(str(tenant_id))}"
    if account_id is not None:
        return f"A#{_check_id(str(account_id))}"
    return SYSTEM_CHAIN


def parse_chain(chain: str) -> tuple[str, str | None]:
    """("T"|"A", id) or ("SYS", None); ValueError for anything else."""
    if chain == SYSTEM_CHAIN:
        return SYSTEM_CHAIN, None
    if isinstance(chain, str) and chain[:2] in ("T#", "A#"):
        return chain[0], _check_id(chain[2:])
    raise ValueError(f"not an audit chain: {chain!r}")


def check_chain_call(scope: Scope, chain: str) -> None:
    """System: any chain. A tenant scope: its `T#t`, and `A#a` of the person it names. A person: its own `A#a`."""
    kind, ident = parse_chain(chain)
    if isinstance(scope, SystemScope):
        return
    if isinstance(scope, TenantScope) and ((kind == "T" and ident == scope.tenant_id)
                                           or (kind == "A" and scope.account_id is not None
                                               and ident == scope.account_id)):
        return
    if isinstance(scope, PersonScope) and kind == "A" and ident == scope.account_id:
        return
    raise ScopeViolation("outside the bound scope")


def check_append_args(chain: str, tenant_id) -> None:
    kind, ident = parse_chain(chain)
    if tenant_id is not None and not isinstance(tenant_id, str):
        raise ValueError("tenant_id must be a string or None")
    if kind == "T" and tenant_id != ident:
        raise ValueError("a tenant chain only holds that tenant's events")


def _jsonable(v):
    """Item values read back from the store are Decimal: integral ones hash as ints, others as their exact string."""
    if isinstance(v, Decimal):
        return int(v) if v == v.to_integral_value() else str(v)
    raise TypeError(f"not JSON serialisable in an audit detail: {type(v).__name__}")


def canonical_json(v) -> str:
    return json.dumps(v if v is not None else {}, sort_keys=True, separators=(",", ":"), default=_jsonable)


HASH_VERSION = "arachne-audit-v2"


def _field(v: str | None) -> bytes:
    """`<len>:<bytes>,` (netstring) for a string, `~` for None: prefix-free, so a sequence of fields parses one way."""
    if v is None:
        return b"~"
    if not isinstance(v, str):
        raise TypeError(f"audit hash fields are strings, got {type(v).__name__}")
    b = v.encode("utf-8")
    return str(len(b)).encode("ascii") + b":" + b + b","


def audit_preimage(chain: str, seq: int, prev: str, tenant_id: str | None, actor: str, action: str,
                   resource: str | None, detail: dict | None, ts: str) -> bytes:
    """The exact bytes `audit_hash` digests (spec 2.7). `seq` is the entry's position (its key), `chain` its chain."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ValueError("seq must be a positive int")
    for name, v in (("chain", chain), ("prev", prev), ("actor", actor), ("action", action), ("ts", ts)):
        if not isinstance(v, str):
            raise TypeError(f"{name} must be a string")
    return b"".join(_field(f) for f in (HASH_VERSION, chain, str(seq), prev, tenant_id, actor, action, resource,
                                        canonical_json(detail), ts))


def audit_hash(chain: str, seq: int, prev: str, tenant_id: str | None, actor: str, action: str, resource: str | None,
               detail: dict | None, ts: str) -> str:
    return hashlib.sha256(audit_preimage(chain, seq, prev, tenant_id, actor, action, resource, detail, ts)).hexdigest()


def bounded_detail(detail: dict | None) -> dict:
    d = dict(detail or {})
    raw = canonical_json(d).encode("utf-8")
    if len(raw) <= DETAIL_MAX_BYTES:
        return d
    return {"truncated": True, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _cancelled(e: TransactionConflict, i: int) -> bool:
    return len(e.reasons) > i and e.reasons[i] == "ConditionalCheckFailed"


def _row(item: dict) -> dict:
    return {"seq": int(item["seq"]), "tenant_id": item.get("tenant_id"), "actor": item["actor"],
            "action": item["action"], "resource": item.get("resource"), "detail": json.loads(item["detail"]),
            "prev_hash": item["prev_hash"], "hash": item["hash"], "ts": item["ts"]}


class ItemAuditLog:
    """AuditLog port bound to a scope (rules in `check_chain_call`; `chains()` is system only)."""

    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(UTC))

    def append(self, chain: str, tenant_id: str | None, actor: str, action: str, resource: str | None = None,
               detail: dict | None = None) -> int:
        check_chain_call(self.scope, chain)
        check_append_args(chain, tenant_id)
        detail = bounded_detail(detail)
        head_key = keys.chain_head_key(chain)
        for n in range(RETRY_BUDGET):
            head = self.items.get(head_key)
            seq = int(head["seq"]) if head is not None and "seq" in head else 0
            prev = head["hash"] if seq else GENESIS
            ts = iso(self.clock())
            h = audit_hash(chain, seq + 1, prev, tenant_id, actor, action, resource, detail, ts)
            entry = {"type": "audit", "seq": seq + 1, "actor": actor, "action": action,
                     "detail": canonical_json(detail), "prev_hash": prev, "hash": h, "ts": ts}
            if tenant_id is not None:
                entry["tenant_id"] = tenant_id
            if resource is not None:
                entry["resource"] = resource
            actions = [Update(head_key, [Set("seq", seq + 1), Set("hash", h)], Eq("seq", seq) if seq else NotExists("seq")),
                       Put(keys.audit_entry_key(chain, seq + 1), entry, NotExists("PK"))]
            if not seq:
                actions.append(Put(keys.audit_chain_index_key(chain), {"type": "audit_chain", "chain": chain}))
            try:
                self.items.transact(actions)
                return seq + 1
            except TransactionConflict as e:
                if not _cancelled(e, 0) and _cancelled(e, 1):
                    raise ChainCorrupt(f"{chain}: entry {seq + 1} exists behind the head") from None
            except IdempotentParameterMismatch:
                pass
            time.sleep(_rng.uniform(0, min(0.2, 0.005 * 2 ** n)))
        raise Busy(1)

    def head(self, chain: str) -> tuple[int, str]:
        """(seq, hash) of the chain's head; (0, GENESIS) for a chain with no entries."""
        check_chain_call(self.scope, chain)
        head = self.items.get(keys.chain_head_key(chain))
        if head is None or "seq" not in head:
            return 0, GENESIS
        return int(head["seq"]), head["hash"]

    def entries(self, chain: str, *, after: int = 0, limit: int = 100) -> list[dict]:
        """Entries with seq > `after`, oldest first, at most `limit` (1..1000). Page with after=<last seq>."""
        check_chain_call(self.scope, chain)
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise ValueError("after must be a non-negative int")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 0 < limit <= 1000:
            raise ValueError("limit must be in 1..1000")
        out: list[dict] = []
        start = None
        while len(out) < limit:
            page = self.items.query("audit", f"CH#{chain}", sk_between=(f"E#{after + 1:012d}", f"E#{10 ** 12 - 1}"),
                                    limit=limit - len(out), start=start)
            out += [_row(i) for i in page.items]
            if page.next is None:
                break
            start = page.next
        return out

    def verify(self, chain: str) -> int:
        """0 if the chain is intact, else the first broken seq: a recomputed hash or `prev_hash` link that differs,
        a missing seq, or a head that is not the last entry (a cut tail reports the first missing seq)."""
        check_chain_call(self.scope, chain)
        prev, expected, start = GENESIS, 1, None
        while True:
            page = self.items.query("audit", f"CH#{chain}", sk_prefix="E#", limit=500, start=start)
            for item in page.items:
                if int(item["seq"]) != expected or item["SK"] != f"E#{expected:012d}":
                    return expected
                detail = json.loads(item["detail"])
                if item["prev_hash"] != prev or item["hash"] != audit_hash(
                        chain, expected, prev, item.get("tenant_id"), item["actor"], item["action"], item.get("resource"), detail,
                        item["ts"]):
                    return expected
                prev, expected = item["hash"], expected + 1
            if page.next is None:
                break
            start = page.next
        last = expected - 1
        seq, h = self.head(chain)
        if seq > last:
            return last + 1
        if seq < last:
            return seq + 1
        if last and h != prev:
            return last
        return 0

    def chains(self) -> list[str]:
        require_system(self.scope)
        out, start = [], None
        while True:
            page = self.items.query("audit", keys.AUDIT_CHAINS_PARTITION, sk_prefix="CH#", limit=1000, start=start)
            out += [i["chain"] for i in page.items]
            if page.next is None:
                return out
            start = page.next


def _person_of(actor, detail) -> str | None:
    if isinstance(detail, dict) and isinstance(detail.get("account_id"), str):
        return detail["account_id"]
    if isinstance(actor, str) and actor.startswith("account:"):
        return actor[len("account:"):]
    return None


class AuditSink:
    """Unscoped writer with the legacy `db.audit(tenant_id, actor, action, resource=None, detail=None)` shape; returns
    the entry's seq. Chain: `chain=` if given, else `T#tenant_id`, else `A#<account>` where the account is
    `account_id=`, else `detail["account_id"]`, else an `account:<id>` actor; otherwise `SYS`. Only for callers that
    already enforced their own scope (repositories, services); request handlers use the scoped port."""

    def __init__(self, items: ItemStore, clock: Callable[[], dt.datetime] | None = None):
        self._log = ItemAuditLog(items, SystemScope("audit-sink"), clock)

    def __call__(self, tenant_id: str | None, actor: str, action: str, resource: str | None = None,
                 detail: dict | None = None, *, account_id: str | None = None, chain: str | None = None) -> int:
        tenant_id = None if tenant_id is None else str(tenant_id)
        if chain is None:
            person = account_id if account_id is not None else _person_of(actor, detail)
            try:
                chain = chain_for(tenant_id, person)
            except ValueError:
                if tenant_id is not None or account_id is not None:
                    raise
                chain = SYSTEM_CHAIN  # an unusable derived id: keep the event, on the system chain
        return self._log.append(chain, tenant_id, actor, action, resource, detail)
