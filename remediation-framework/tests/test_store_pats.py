"""PatRepo port contract (MCP personal access tokens) on every backend: the Postgres wrapper over PatStore, the
in-memory item engine and DynamoDB Local. Behaviour pinned here is what the token routes and the MCP server rely on:
  - only sha256(raw) is stored; lookup hashes first and addresses ONE record by that hash (never a query or scan, and
    the raw value never reaches the store);
  - a token resolves to exactly the account + organisation it was issued for; another person can neither list, revoke
    nor touch it, and person-bound repos refuse other people's ids;
  - revocation is immediate and idempotent; at most MAX_ACTIVE live tokens per person (revoked ones do not count),
    also under concurrent creates;
  - last_used_at is throttled to once per TOUCH_EVERY and never resurrects a removed token;
  - a deleted account's and a deleted organisation's tokens stop resolving and are removed.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import threading
import uuid

import pytest

from remediation.accounts import pats as pats_mod
from remediation.accounts.pats import PREFIX, NotAMember, TokenLimit, TokenRef, hash_token
from remediation.store import keys
from remediation.store.errors import ScopeViolation
from remediation.store.factory import open_store
from remediation.store.items import Set, Update
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope
from store_contract import SALT, Acc, ItemHooks, PostgresHooks, audit_events

UTC = dt.timezone.utc


class Clock:
    def __init__(self):
        self.t = dt.datetime.now(UTC)

    def __call__(self):
        return self.t


@pytest.fixture(params=["postgres", "memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def B(request):
    """(store, hooks, backend) with an injected clock on the item backends (Postgres uses SQL now())."""
    clock = Clock()
    if request.param == "postgres":
        db = request.getfixturevalue("db")
        store = open_store("postgres", db=db, salt=SALT)
        hooks = PostgresHooks(db, request.getfixturevalue("pg_urls")[0])
    elif request.param == "memory":
        store = open_store("memory", salt=SALT, clock=clock)
        hooks = ItemHooks("memory", store)
    else:
        store = open_store("dynamodb", client=request.getfixturevalue("dynamodb_local").client, env="local", salt=SALT,
                           clock=clock)
        hooks = ItemHooks("dynamodb", store)
    store.test_clock, store.test_backend, store.test_hooks = clock, request.param, hooks
    return store


def person(store):
    a = Acc(store).sign_in("github", uuid.uuid4().hex[:12], f"pat-{uuid.uuid4().hex[:10]}@example.com", True, "P")
    return a.id, a.personal_tenant_id


def mine(store, aid):
    return store.bind(PersonScope(aid)).pats


def pre(store):
    return store.bind(PreAuthScope()).pats


# ---- probes (raw storage, per backend) -----------------------------------------------------------------------------
def _owner(store, sql, **p):
    from sqlalchemy import create_engine, text
    e = create_engine(store.test_hooks.owner_url)
    try:
        with e.begin() as c:
            r = c.execute(text(sql), p)
            return r.all() if r.returns_rows else []
    finally:
        e.dispose()


def stored_text(store) -> str:
    """Every stored PAT record (Postgres: every mcp_tokens row; items: every item of the store) as text."""
    if store.test_backend == "postgres":
        return " ".join(r[0] for r in _owner(store, "SELECT row_to_json(t)::text FROM mcp_tokens t"))
    if store.test_backend == "memory":
        return json.dumps(list(store.items._items.values()), default=str)
    c, out, kw = store.items._c, [], {"TableName": store.items._table("main")}
    while True:
        r = c.scan(**kw)
        out += r["Items"]
        if "LastEvaluatedKey" not in r:
            return json.dumps(out, default=str)
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]


def last_used(store, aid, tid):
    return {t["id"]: t["last_used_at"] for t in mine(store, aid).list(aid)}[tid]


def backdate_use(store, aid, tid, days=2):
    if store.test_backend == "postgres":
        _owner(store, "UPDATE mcp_tokens SET last_used_at = now() - make_interval(days => :d) WHERE id = :i", d=days,
               i=tid)
    else:
        old = (store.test_clock() - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        store.items.write(Update(keys.pat_person_key(aid, tid), [Set("last_used_at", old)]))


def delete_org(store, tenant):
    """What deleting an organisation does to its tokens: Postgres, the FK cascade of the tenant row; items, the
    system-scope tenant sweep the deletion runs."""
    if store.test_backend == "postgres":
        _owner(store, "DELETE FROM tenants WHERE id = :t", t=tenant)
    else:
        assert store.bind(SystemScope("org-delete")).pats.delete_for_tenant(tenant) >= 1


def remove_member(store, tenant, aid):
    if store.test_backend == "postgres":
        _owner(store, "DELETE FROM memberships WHERE tenant_id = :t AND account_id = :a", t=tenant, a=aid)
    else:
        from remediation.store.items import Delete
        store.items.transact([Delete(keys.membership_person_key(aid, tenant)),
                              Delete(keys.membership_tenant_key(tenant, aid))])


class Spy:
    """Records every ItemStore call (method, args) made through `store.items`; Postgres: every SQL statement + params."""

    def __init__(self, store):
        self.store, self.calls = store, []

    def __enter__(self):
        if self.store.test_backend == "postgres":
            from sqlalchemy import event
            self._engine = self.store.db.engine

            def before(conn, cursor, statement, params, context, executemany):
                self.calls.append(("sql", statement, json.dumps(params, default=str)))
            self._fn = before
            event.listen(self._engine, "before_cursor_execute", before)
        else:
            items, self._saved = self.store.items, {}
            for name in ("get", "query", "write", "transact", "transact_get"):
                real = getattr(items, name)
                self._saved[name] = real

                def wrap(*a, _n=name, _r=real, **k):
                    self.calls.append((_n, repr(a), repr(k)))
                    return _r(*a, **k)
                setattr(items, name, wrap)
        return self

    def __exit__(self, *exc):
        if self.store.test_backend == "postgres":
            from sqlalchemy import event
            event.remove(self._engine, "before_cursor_execute", self._fn)
        else:
            for name in self._saved:
                delattr(self.store.items, name)


# ---- issuance ------------------------------------------------------------------------------------------------------
def test_create_returns_the_secret_once_and_stores_only_its_hash(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "Claude Desktop")
    assert re.fullmatch(r"arpat_[A-Za-z0-9_-]{43}", raw)
    assert set(rec) == {"id", "label", "tenant_id", "created_at", "last_used_at", "revoked_at", "revoked"}
    assert rec["label"] == "Claude Desktop" and rec["tenant_id"] == t and rec["revoked"] is False
    assert rec["last_used_at"] is None and rec["revoked_at"] is None
    assert dt.datetime.fromisoformat(rec["created_at"]).tzinfo is not None
    assert str(uuid.UUID(rec["id"])) == rec["id"]
    stored = stored_text(B)
    assert hash_token(raw) in stored and raw[len(PREFIX):] not in stored
    assert mine(B, aid).list(aid) == [rec]
    B.test_clock.t += dt.timedelta(seconds=1)
    raw2, rec2 = mine(B, aid).create(aid, t, "second")
    assert raw2 != raw and rec2["id"] != rec["id"]
    assert [r["id"] for r in mine(B, aid).list(aid)] == [rec2["id"], rec["id"]]  # newest first


def test_create_requires_membership_of_the_organisation(B):
    aid, _ = person(B)
    _, other = person(B)
    with pytest.raises(NotAMember):
        mine(B, aid).create(aid, other, "x")
    with pytest.raises(NotAMember):
        mine(B, aid).create(aid, str(uuid.uuid4()), "x")
    assert mine(B, aid).list(aid) == []


# ---- lookup: hash, then one addressed read --------------------------------------------------------------------------
def test_lookup_resolves_to_the_issuing_account_and_organisation(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    assert pre(B).lookup(raw) == TokenRef(rec["id"], aid, t)
    assert B.bind(SystemScope("probe")).pats.lookup(raw) == TokenRef(rec["id"], aid, t)
    for bad in ("", "arpat_", "arpat_short", PREFIX + "A" * 43, PREFIX + "A" * 42 + "!", PREFIX + "A" * 44,
                raw + "x", raw[:-1], hash_token(raw), "Bearer " + raw):
        assert pre(B).lookup(bad) is None


def test_lookup_hashes_first_and_never_scans_or_sends_the_raw_secret(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    secret = raw[len(PREFIX):]
    with Spy(B) as spy:
        assert pre(B).lookup(raw) is not None
        assert pre(B).lookup(PREFIX + "B" * 43) is None                           # well formed, unknown
    assert spy.calls and not [c for c in spy.calls if secret in " ".join(c)]
    if B.test_backend == "postgres":
        assert all("mcp_token_lookup" in c[1] for c in spy.calls if "mcp_tokens" in c[1] or "mcp_token" in c[1])
        assert any(hash_token(raw) in c[2] for c in spy.calls)
    else:
        assert {c[0] for c in spy.calls} == {"get"}                               # addressed reads only
        hits = [c for c in spy.calls if "PAT#" in c[1]]
        assert len(hits) == 2 and hash_token(raw) in hits[0][1]
    with Spy(B) as spy:                                                           # malformed: no store call at all
        assert pre(B).lookup(PREFIX + "short") is None
        assert pre(B).lookup("not-a-pat") is None
    assert spy.calls == []


# ---- revocation ----------------------------------------------------------------------------------------------------
def test_revocation_is_immediate_idempotent_and_owner_only(B):
    aid, t = person(B)
    bid, _ = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    assert mine(B, bid).revoke(bid, rec["id"]) is None                            # not B's
    assert mine(B, bid).revoke(bid, "not-a-uuid") is None
    assert mine(B, bid).revoke(bid, str(uuid.uuid4())) is None
    assert pre(B).lookup(raw) is not None
    gone = mine(B, aid).revoke(aid, rec["id"])
    assert gone["id"] == rec["id"] and gone["revoked"] is True and gone["revoked_at"]
    assert pre(B).lookup(raw) is None                                             # immediately
    again = mine(B, aid).revoke(aid, rec["id"])
    assert again["revoked"] is True and again["revoked_at"] == gone["revoked_at"]  # idempotent
    assert mine(B, aid).revoke(aid, rec["id"].upper())["id"] == rec["id"]         # uuid forms normalise
    listed = mine(B, aid).list(aid)
    assert [r["id"] for r in listed] == [rec["id"]] and listed[0]["revoked"] is True


# ---- isolation -----------------------------------------------------------------------------------------------------
def test_person_bound_repos_refuse_other_peoples_ids(B):
    aid, t = person(B)
    bid, tb = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    ref = pre(B).lookup(raw)
    b = mine(B, bid)
    for call in (lambda: b.list(aid), lambda: b.create(aid, t, "x"), lambda: b.revoke(aid, rec["id"]),
                 lambda: b.touch(ref), lambda: b.lookup(raw),
                 lambda: pre(B).create(aid, t, "x"), lambda: pre(B).list(aid), lambda: pre(B).revoke(aid, rec["id"]),
                 lambda: B.bind(TenantScope(t, aid)).pats.lookup(raw),
                 lambda: B.bind(TenantScope(t)).pats.list(aid), lambda: B.bind(TenantScope(t, bid)).pats.list(aid),
                 lambda: B.bind(SystemScope("x")).pats.create(aid, t, "x"),
                 lambda: mine(B, aid).list(aid + "#x"), lambda: mine(B, aid).delete_for_tenant(t)):
        with pytest.raises(ScopeViolation):
            call()
    assert b.list(bid) == [] and pre(B).lookup(raw) == TokenRef(rec["id"], aid, t)
    raw_b, rec_b = b.create(bid, tb, "b")
    assert pre(B).lookup(raw_b) == TokenRef(rec_b["id"], bid, tb)
    assert [r["id"] for r in mine(B, aid).list(aid)] == [rec["id"]]


def test_a_token_pinned_to_a_shared_organisation_still_belongs_to_its_person(B):
    acc = Acc(B)
    aid, _ = person(B)
    bid, _ = person(B)
    org = acc.create_org(aid, "shared-" + uuid.uuid4().hex[:6])
    b_email = B.bind(PersonScope(bid)).accounts.get(bid).email
    acc.accept_invite(bid, acc.invite(org, aid, b_email, "admin"))
    raw, rec = mine(B, bid).create(bid, org, "b-in-a")
    assert pre(B).lookup(raw) == TokenRef(rec["id"], bid, org)                    # B, never the org's owner A
    assert mine(B, aid).list(aid) == [] and mine(B, aid).revoke(aid, rec["id"]) is None


# ---- the cap -------------------------------------------------------------------------------------------------------
def test_at_most_25_live_tokens_per_person_revoked_ones_do_not_count(B):
    assert pats_mod.MAX_ACTIVE == 25
    aid, t = person(B)
    bid, tb = person(B)
    recs = [mine(B, aid).create(aid, t, f"t{i}")[1] for i in range(25)]
    with pytest.raises(TokenLimit):
        mine(B, aid).create(aid, t, "26th")
    mine(B, bid).create(bid, tb, "b's own")                                       # per person, not global
    mine(B, aid).revoke(aid, recs[0]["id"])
    mine(B, aid).revoke(aid, recs[0]["id"])                                       # a repeat revoke frees nothing more
    mine(B, aid).create(aid, t, "replacement")
    with pytest.raises(TokenLimit):
        mine(B, aid).create(aid, t, "27th")
    assert len(mine(B, aid).list(aid)) == 26


def test_the_cap_holds_under_concurrent_creates(B, monkeypatch):
    monkeypatch.setattr(pats_mod, "MAX_ACTIVE", 3)
    aid, t = person(B)
    results, lock = [], threading.Lock()

    def go(i):
        try:
            mine(B, aid).create(aid, t, f"c{i}")
            r = "ok"
        except TokenLimit:
            r = "limit"
        with lock:
            results.append(r)
    threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert results.count("ok") == 3 and results.count("limit") == 5
    assert len(mine(B, aid).list(aid)) == 3


# ---- last_used_at --------------------------------------------------------------------------------------------------
def test_touch_sets_last_used_at_at_most_once_per_window(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    ref = pre(B).lookup(raw)
    assert last_used(B, aid, rec["id"]) is None
    mine(B, aid).touch(ref)
    first = last_used(B, aid, rec["id"])
    assert first is not None and dt.datetime.fromisoformat(first).tzinfo is not None
    B.test_clock.t += dt.timedelta(seconds=5)
    mine(B, aid).touch(ref)
    assert last_used(B, aid, rec["id"]) == first                                  # throttled
    backdate_use(B, aid, rec["id"])
    mine(B, aid).touch(ref)
    assert dt.datetime.fromisoformat(last_used(B, aid, rec["id"])) > dt.datetime.fromisoformat(first)  # bumped again


def test_touch_never_resurrects_a_removed_token(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    ref = pre(B).lookup(raw)
    Acc(B).delete_account(aid)
    B.bind(PersonScope(aid)).pats.touch(ref)                                      # no error, nothing written
    assert rec["id"] not in stored_text(B)
    ghost = TokenRef(str(uuid.uuid4()), ref.account_id, ref.tenant_id)
    bid, _ = person(B)
    mine(B, bid).touch(TokenRef(ghost.token_id, bid, ghost.tenant_id))
    assert mine(B, bid).list(bid) == []


# ---- account and organisation deletion -----------------------------------------------------------------------------
def test_deleted_account_tokens_stop_resolving_and_are_removed(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    revoked_raw, revoked = mine(B, aid).create(aid, t, "y")
    mine(B, aid).revoke(aid, revoked["id"])
    Acc(B).delete_account(aid)
    assert pre(B).lookup(raw) is None
    stored = stored_text(B)
    assert hash_token(raw) not in stored and rec["id"] not in stored and revoked["id"] not in stored


def test_deleting_an_organisation_removes_its_tokens_and_frees_the_cap(B, monkeypatch):
    monkeypatch.setattr(pats_mod, "MAX_ACTIVE", 2)
    acc = Acc(B)
    aid, personal = person(B)
    bid, _ = person(B)
    org = acc.create_org(aid, "doomed-" + uuid.uuid4().hex[:6])
    b_email = B.bind(PersonScope(bid)).accounts.get(bid).email
    acc.accept_invite(bid, acc.invite(org, aid, b_email, "member"))
    raw_a, rec_a = mine(B, aid).create(aid, org, "a-in-org")
    raw_b, rec_b = mine(B, bid).create(bid, org, "b-in-org")
    _, rec_r = mine(B, bid).create(bid, org, "b-revoked")
    mine(B, bid).revoke(bid, rec_r["id"])
    raw_p, rec_p = mine(B, aid).create(aid, personal, "a-personal")
    with pytest.raises(TokenLimit):
        mine(B, aid).create(aid, personal, "full")
    delete_org(B, org)
    assert pre(B).lookup(raw_a) is None and pre(B).lookup(raw_b) is None
    assert pre(B).lookup(raw_p) == TokenRef(rec_p["id"], aid, personal)          # other organisations untouched
    assert [r["id"] for r in mine(B, aid).list(aid)] == [rec_p["id"]]
    assert mine(B, bid).list(bid) == []
    stored = stored_text(B)
    for r in (rec_a, rec_b, rec_r):
        assert r["id"] not in stored
    mine(B, aid).create(aid, personal, "fits again")                              # the cap was freed


def test_delete_for_tenant_is_system_only(B):
    aid, t = person(B)
    for scope in (PersonScope(aid), PreAuthScope(), TenantScope(t, aid), TenantScope(t)):
        with pytest.raises(ScopeViolation):
            B.bind(scope).pats.delete_for_tenant(t)


# ---- no secret in audit --------------------------------------------------------------------------------------------
def test_the_port_audits_nothing_and_stores_no_secret(B):
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    mine(B, aid).touch(pre(B).lookup(raw))
    mine(B, aid).revoke(aid, rec["id"])
    if B.test_backend != "postgres":
        assert not [e for e in audit_events(B) if raw[len(PREFIX):] in json.dumps(e, default=str)]
    assert raw[len(PREFIX):] not in stored_text(B)


# ---- item backends: races and an interrupted deletion ---------------------------------------------------------------
def _items_only(store):
    if store.test_backend == "postgres":
        pytest.skip("item layout (Postgres: pg_advisory_xact_lock + FK cascade, covered above)")


def test_item_cap_condition_holds_when_a_create_lands_between_read_and_write(B, monkeypatch):
    """A create that commits after this create read the counter but before its transaction: the counter's own
    condition (live < MAX_ACTIVE) must refuse the second one; the retry then sees the limit."""
    _items_only(B)
    monkeypatch.setattr(pats_mod, "MAX_ACTIVE", 1)
    aid, t = person(B)
    real, fired = B.items.transact, []

    def transact(actions, token=None):
        if not fired and any(a.key.pk.startswith("PAT#") for a in actions):
            fired.append(True)
            B.items.transact = real
            mine(B, aid).create(aid, t, "sneaky")                                 # lands first
            B.items.transact = transact
        return real(actions, token)
    B.items.transact = transact
    try:
        with pytest.raises(TokenLimit):
            mine(B, aid).create(aid, t, "late")
    finally:
        B.items.transact = real
    assert fired and [r["label"] for r in mine(B, aid).list(aid)] == ["sneaky"]


def test_item_lookup_refuses_a_dead_persons_token_while_cleanup_is_pending(B):
    """After the deletion core, before the cleanup (crash), the token items still exist: only lookup's live-profile
    re-check keeps them from authenticating; a resumed cleanup then removes them."""
    _items_only(B)
    from remediation.store.items import Delete

    class Crash(Exception):
        pass
    aid, t = person(B)
    raw, rec = mine(B, aid).create(aid, t, "x")
    real = B.items.transact

    def transact(actions, token=None):
        if any(isinstance(a, Delete) and a.key.pk.startswith("A#")                # the cleanup, not the core
               and a.key.sk.startswith((keys.SK_MEMBERSHIP, keys.SK_PAT)) for a in actions):
            raise Crash()
        return real(actions, token)
    B.items.transact = transact
    try:
        with pytest.raises(Crash):
            Acc(B).delete_account(aid)
    finally:
        B.items.transact = real
    assert hash_token(raw) in stored_text(B)                                      # not swept yet
    assert pre(B).lookup(raw) is None
    assert B.bind(SystemScope("sweep")).accounts.finish_deletions() >= 0
    if B.test_backend == "memory":                                                 # GSI is immediate in memory
        assert hash_token(raw) not in stored_text(B)
