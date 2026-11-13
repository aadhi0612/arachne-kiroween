"""AuditLog port (spec 1.2 audit table, 2.7): per-chain hash-chained audit on items, the S3 anchor, and the Postgres
wrapper over today's single global chain. Item cases run on the memory engine and DynamoDB Local."""
from __future__ import annotations

import datetime as dt
import json
import threading
import uuid
from decimal import Decimal

import pytest

from remediation.store import keys
from remediation.store.audit_anchor import anchor_heads, anchor_key, verify_with_anchor
from remediation.store.blobs import MemoryBlobStore
from remediation.store.errors import ScopeViolation
from remediation.store.item.audit import (
    GENESIS,
    AuditSink,
    ChainCorrupt,
    audit_hash,
    chain_for,
    canonical_json,
)
from remediation.store.items import Delete, Put, Set, Update
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope

SALT = b"test-salt"
SYS = SystemScope("test")
NOW = dt.datetime(2026, 11, 13, 10, 30, tzinfo=dt.timezone.utc)


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def store(request):
    from remediation.store.factory import open_store
    if request.param == "memory":
        return open_store("memory", salt=SALT)
    return open_store("dynamodb", client=request.getfixturevalue("dynamodb_local").client, env="local", salt=SALT)


def _t():
    return f"t{uuid.uuid4().hex[:10]}"


def _log(store, scope=SYS):
    return store.bind(scope).audit


def _entry(store, chain, seq):
    return store.items.get(keys.audit_entry_key(chain, seq))


def _rewrite(store, chain, at, **changes):
    """An admin rewriting one stored entry in place (bypassing the port)."""
    item = dict(_entry(store, chain, at))
    item.update(changes)
    store.items.write(Put(keys.audit_entry_key(chain, at), item))


def _relink(store, chain, seq, tenant, actor, action, resource, detail):
    """An admin forging entry `seq` self-consistently (its own hash is right) and fixing the head if it is the last."""
    item = dict(_entry(store, chain, seq))
    h = audit_hash(item["prev_hash"], tenant, actor, action, resource, detail, item["ts"])
    item.update(actor=actor, action=action, detail=canonical_json(detail), hash=h)
    store.items.write(Put(keys.audit_entry_key(chain, seq), item))
    head = store.items.get(keys.chain_head_key(chain))
    if int(head["seq"]) == seq:
        store.items.write(Update(keys.chain_head_key(chain), [Set("hash", h)]))
    return h


# hashing and chains ---------------------------------------------------------------------------------------------------
def test_chain_for():
    assert chain_for("t1", None) == "T#t1"
    assert chain_for("t1", "a1") == "T#t1"
    assert chain_for(None, "a1") == "A#a1"
    assert chain_for(None, None) == "SYS"
    with pytest.raises(ValueError):
        chain_for("x#y", None)
    with pytest.raises(ValueError):
        chain_for("", None)


def test_audit_hash_is_canonical_and_covers_every_field():
    base = ("0" * 64, "t", "actor", "act", "res", {"b": 1, "a": [1, 2]}, "2026-11-13T10:30:00.000000Z")
    h = audit_hash(*base)
    assert h == audit_hash(base[0], "t", "actor", "act", "res", {"a": [1, 2], "b": 1}, base[6])  # key order
    assert len(h) == 64
    for i, other in enumerate(["1" * 64, "u", "actor2", "act2", "res2", {"b": 2, "a": [1, 2]}, "2026-11-13T10:30:01.000000Z"]):
        changed = list(base)
        changed[i] = other
        assert audit_hash(*changed) != h, i
    assert audit_hash(base[0], None, "a", "b", None, None, base[6]) == audit_hash(base[0], "", "a", "b", "", {}, base[6])
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"\\u00e9","b":1}'
    audit_hash(base[0], "t", "a", "b", None, {"args": "\ud800"}, base[6])
    assert canonical_json({"q": Decimal("3"), "r": Decimal("1.5")}) == '{"q":3,"r":"1.5"}'  # a lone surrogate (user input) hashes


# append ---------------------------------------------------------------------------------------------------------------
def test_append_increments_seq_and_links_hash(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    assert log.append(chain, t, "account:a", "job.submit", "j1", {"x": 1.5}) == 1
    assert log.append(chain, t, "account:a", "pr.open", "j1") == 2
    e1, e2 = _entry(store, chain, 1), _entry(store, chain, 2)
    assert e1["prev_hash"] == GENESIS
    assert e1["hash"] == audit_hash(GENESIS, t, "account:a", "job.submit", "j1", {"x": 1.5}, e1["ts"])
    assert e2["prev_hash"] == e1["hash"]
    head = store.items.get(keys.chain_head_key(chain))
    assert int(head["seq"]) == 2 and head["hash"] == e2["hash"]
    assert log.verify(chain) == 0
    rows = log.entries(chain)
    assert [r["seq"] for r in rows] == [1, 2] and rows[0]["detail"] == {"x": 1.5} and rows[1]["detail"] == {}
    assert rows[0]["tenant_id"] == t and rows[0]["resource"] == "j1"


def test_entries_paginate(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(5):
        log.append(chain, t, "x", f"a{i}")
    assert [r["seq"] for r in log.entries(chain, after=0, limit=2)] == [1, 2]
    assert [r["seq"] for r in log.entries(chain, after=2, limit=2)] == [3, 4]
    assert [r["seq"] for r in log.entries(chain, after=4, limit=10)] == [5]
    assert log.entries(chain, after=5) == []


def test_concurrent_appends_one_chain_no_gaps(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    seqs, errors = [], []

    def go(i):
        try:
            seqs.append(log.append(chain, t, f"w{i}", "mcp.call", str(i)))
        except Exception as e:  # pragma: no cover - surfaced by the assert
            errors.append(e)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(20)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert errors == []
    assert sorted(seqs) == list(range(1, 21))
    assert [r["seq"] for r in log.entries(chain, limit=100)] == list(range(1, 21))
    assert log.verify(chain) == 0


def test_lost_race_is_reread_and_retried(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    log.append(chain, t, "x", "first")
    real, fired = store.items.transact, []

    def transact(actions, token=None):
        if not fired:  # another writer extends the chain between our head read and our transaction
            fired.append(True)
            store.items.transact = real
            assert log.append(chain, t, "y", "racer") == 2
        return real(actions, token)

    store.items.transact = transact
    try:
        assert log.append(chain, t, "x", "slow") == 3
    finally:
        store.items.transact = real
    assert [r["action"] for r in log.entries(chain)] == ["first", "racer", "slow"] and log.verify(chain) == 0


def test_tampered_prev_hash_field_detected(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    _rewrite(store, chain, 2, prev_hash="e" * 64)
    assert log.verify(chain) == 2


def test_tampered_seq_attribute_detected(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    _rewrite(store, chain, 2, seq=7)  # seq is not hashed: its key position is what verify checks
    assert log.verify(chain) == 2


def test_tampered_entry_detected_at_seq(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(4):
        log.append(chain, t, "x", f"a{i}", None, {"i": i})
    _rewrite(store, chain, 3, detail=canonical_json({"i": 99}))
    assert log.verify(chain) == 3


def test_self_consistent_forgery_breaks_the_next_link(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(4):
        log.append(chain, t, "x", f"a{i}")
    _relink(store, chain, 2, t, "x", "forged", None, None)
    assert log.verify(chain) == 3


def test_deleted_middle_entry_detected(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(4):
        log.append(chain, t, "x", f"a{i}")
    store.items.write(Delete(keys.audit_entry_key(chain, 2)))
    assert log.verify(chain) == 2


def test_truncated_tail_detected(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(4):
        log.append(chain, t, "x", f"a{i}")
    store.items.write(Delete(keys.audit_entry_key(chain, 4)))
    assert log.verify(chain) == 4


def test_head_hash_mismatch_detected(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    store.items.write(Update(keys.chain_head_key(chain), [Set("hash", "f" * 64)]))
    assert log.verify(chain) == 3


def test_entry_put_never_overwrites(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    log.append(chain, t, "x", "first")
    log.append(chain, t, "x", "second")
    before = _entry(store, chain, 2)
    store.items.write(Update(keys.chain_head_key(chain), [Set("seq", 1)]))  # head rolled back under live entries
    with pytest.raises(ChainCorrupt):
        log.append(chain, t, "x", "third")
    assert _entry(store, chain, 2) == before


def test_empty_chain_verifies(store):
    assert _log(store).verify(chain_for(_t(), None)) == 0


def test_large_detail_is_stubbed_not_refused(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    log.append(chain, t, "x", "mcp.call", "tool", {"args": "y" * 200_000})
    d = log.entries(chain)[0]["detail"]
    assert d["truncated"] is True and d["bytes"] > 200_000 and len(d["sha256"]) == 64
    assert log.verify(chain) == 0


def test_tenant_chain_requires_its_tenant(store):
    t = _t()
    with pytest.raises(ValueError):
        _log(store).append(chain_for(t, None), "other", "x", "y")
    with pytest.raises(ValueError):
        _log(store).append("BOGUS", None, "x", "y")


# scope -----------------------------------------------------------------------------------------------------------------
def test_person_events_on_person_chain(store):
    a, t = f"a{uuid.uuid4().hex[:8]}", _t()
    sink = AuditSink(store.items, clock=lambda: NOW)
    sink(None, f"account:{a}", "account.deleted", a, {"orgs": 1})
    sink(t, f"account:{a}", "mcp.call", "tool", {"account_id": a}, chain=chain_for(None, a))
    sink(None, "billing:stripe", "billing.subscription_changed", a, {"plan": "p"}, account_id=a)
    mine = _log(store, PersonScope(a))
    rows = mine.entries(f"A#{a}")
    assert [r["action"] for r in rows] == ["account.deleted", "mcp.call", "billing.subscription_changed"]
    assert rows[1]["tenant_id"] == t
    assert _log(store).entries(chain_for(t, None)) == []
    assert mine.verify(f"A#{a}") == 0
    with pytest.raises(ScopeViolation):
        mine.entries(f"A#other{a}")
    with pytest.raises(ScopeViolation):
        mine.append(chain_for(t, None), t, "x", "y")
    with pytest.raises(ScopeViolation):
        _log(store, PersonScope(a)).chains()


def test_sink_routing_matches_legacy_call_shape(store):
    t, a = _t(), f"a{uuid.uuid4().hex[:8]}"
    sink = AuditSink(store.items)
    assert sink(t, f"account:{a}", "org.created", t, {}) == 1  # tenant event -> T#t
    sink(None, f"account:{a}", "account.identity_linked", a, {"provider": "github"})  # actor names the person
    sink(None, "u", "usage.request", "r1", {"account_id": a})  # detail names the person
    sink(None, "sync", "sync.ok", "osv", {"stats": {"n": 2.5}})  # nobody -> SYS
    log = _log(store)
    assert [r["action"] for r in log.entries(f"T#{t}")] == ["org.created"]
    assert [r["action"] for r in log.entries(f"A#{a}")] == ["account.identity_linked", "usage.request"]
    assert "sync.ok" in [r["action"] for r in log.entries("SYS", after=0, limit=1000)]


def test_tenant_scope_reads_its_chain_only(store):
    t, a = _t(), "a1"
    _log(store).append(chain_for(t, None), t, "x", "y")
    mine = _log(store, TenantScope(t, a))
    assert len(mine.entries(f"T#{t}")) == 1 and mine.verify(f"T#{t}") == 0
    assert mine.append(f"A#{a}", t, "x", "mcp.call") == 1  # its own person chain
    with pytest.raises(ScopeViolation):
        mine.entries(f"T#{t}x")
    with pytest.raises(ScopeViolation):
        mine.append("SYS", None, "x", "y")
    with pytest.raises(ScopeViolation):
        _log(store, PreAuthScope()).append(f"T#{t}", t, "x", "y")


def test_chains_lists_every_chain_once(store):
    t, a = _t(), f"a{uuid.uuid4().hex[:8]}"
    log = _log(store)
    log.append(chain_for(t, None), t, "x", "y")
    log.append(chain_for(t, None), t, "x", "z")
    log.append(chain_for(None, a), None, "x", "y")
    got = log.chains()
    assert got.count(f"T#{t}") == 1 and got.count(f"A#{a}") == 1


# anchors ---------------------------------------------------------------------------------------------------------------
def test_anchor_matches_head(store):
    t = _t()
    log, blobs, chain = _log(store), MemoryBlobStore("audit"), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    assert anchor_heads(log, blobs, NOW) >= 1
    body = json.loads(blobs.get(f"s3://audit/{anchor_key(chain, NOW)}", tenant_id=None))
    head = store.items.get(keys.chain_head_key(chain))
    assert anchor_key(chain, NOW) == f"anchors/{chain}/2026111310.json"
    assert body == {"chain": chain, "seq": 3, "hash": head["hash"], "ts": body["ts"]} and body["ts"]
    log.append(chain, t, "x", "after-anchor")
    assert verify_with_anchor(log, blobs, chain, now=NOW + dt.timedelta(hours=5)) == 0


def test_anchor_mismatch_detected(store):
    t = _t()
    log, blobs, chain = _log(store), MemoryBlobStore("audit"), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    anchor_heads(log, blobs, NOW)
    # an admin rewrites the last entry and the head consistently: the chain alone still verifies
    _relink(store, chain, 3, t, "x", "forged", None, None)
    assert log.verify(chain) == 0
    assert verify_with_anchor(log, blobs, chain, now=NOW) == 3


def test_anchor_beyond_head_detected(store):
    t = _t()
    log, blobs, chain = _log(store), MemoryBlobStore("audit"), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    anchor_heads(log, blobs, NOW)
    # the tail is cut and the head rolled back consistently
    store.items.write(Delete(keys.audit_entry_key(chain, 3)))
    e2 = _entry(store, chain, 2)
    store.items.write(Update(keys.chain_head_key(chain), [Set("seq", 2), Set("hash", e2["hash"])]))
    assert log.verify(chain) == 0
    assert verify_with_anchor(log, blobs, chain, now=NOW) == 3


def test_verify_with_anchor_reports_chain_breaks_too(store):
    t = _t()
    log, blobs, chain = _log(store), MemoryBlobStore("audit"), chain_for(t, None)
    for i in range(3):
        log.append(chain, t, "x", f"a{i}")
    _rewrite(store, chain, 2, action="forged")
    assert verify_with_anchor(log, blobs, chain, now=NOW) == 2


def test_no_anchor_yet_falls_back_to_chain(store):
    t = _t()
    log, chain = _log(store), chain_for(t, None)
    log.append(chain, t, "x", "y")
    assert verify_with_anchor(log, MemoryBlobStore("audit"), chain, now=NOW) == 0


# Postgres wrapper: the single global chain ---------------------------------------------------------------------------
def test_postgres_wrapper_appends_to_the_global_chain(db):
    from remediation.store.factory import open_store
    log = open_store("postgres", db=db, salt=SALT).bind(SYS).audit
    first = log.append("SYS", None, "sync", "sync.ok", "osv", {"n": 1})
    second = log.append(chain_for(None, "x"), None, "sync", "sync.ok", "osv")
    assert second > first > 0
    assert log.verify("SYS") == 0 and log.chains() == ["SYS"]
    t = db.create_tenant(f"audit-{uuid.uuid4().hex[:6]}")
    mine = open_store("postgres", db=db, salt=SALT).bind(TenantScope(t, None)).audit
    a1 = mine.append(f"T#{t}", t, "x", "one", "r", {"n": 1})
    a2 = mine.append(f"T#{t}", t, "x", "two")
    assert [(r["seq"], r["action"], r["detail"]) for r in mine.entries(f"T#{t}")] == [(a1, "one", {"n": 1}), (a2, "two", {})]
    assert [r["seq"] for r in mine.entries(f"T#{t}", after=a1)] == [a2]
    with pytest.raises(ScopeViolation):
        mine.entries(f"T#{uuid.uuid4()}")
    with pytest.raises(ScopeViolation):
        open_store("postgres", db=db, salt=SALT).bind(PreAuthScope()).audit.append("SYS", None, "x", "y")
