"""AccountRepo port contract over every backend: Postgres (transitional adapter), the in-memory item engine and
DynamoDB Local. The cases live in store_contract.py; this module only parametrises them."""
import pytest

from store_contract import ACCOUNT_CASES, run_accounts_contract, store_backend  # noqa: F401  (fixture)


@pytest.mark.parametrize("name", sorted(ACCOUNT_CASES))
def test_accounts_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    ACCOUNT_CASES[name](store, hooks)


def test_run_accounts_contract_runs_every_case(store_backend):  # noqa: F811
    run_accounts_contract(*store_backend)


# Item backends only (memory and DynamoDB Local): deterministic interleavings the thread races above can only hit by
# chance, and the two-phase deletion (atomic core, then resumable cleanup) ---------------------------------------------
@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_store(request):
    from remediation.store.factory import open_store
    from store_contract import SALT
    if request.param == "memory":
        return open_store("memory", salt=SALT)
    local = request.getfixturevalue("dynamodb_local")
    return open_store("dynamodb", client=local.client, env="local", salt=SALT)


def _interpose(store, when, before):
    """Run `before()` once, just ahead of the first transaction `when(actions)` selects (after its pre-reads)."""
    real, fired = store.items.transact, []

    def transact(actions, token=None):
        if not fired and when(actions):
            fired.append(True)
            before()
        return real(actions, token)

    store.items.transact = transact
    return fired


class Crash(Exception):
    pass


def _crash_cleanup(store, times=1):
    """The next `times` deletion-cleanup transactions raise Crash before reaching the store (the process died after
    the core transaction committed). Returns a list that records each crash."""
    real, crashed = store.items.transact, []

    def transact(actions, token=None):
        if len(crashed) < times and _is_cleanup(actions):
            crashed.append(True)
            raise Crash()
        return real(actions, token)

    store.items.transact = transact
    return crashed


def _is_delete(actions):
    from remediation.store.items import Update
    return isinstance(actions[0], Update) and any(getattr(op, "attr", None) == "deleted_at" for op in actions[0].ops)


def _is_cleanup(actions):
    from remediation.store import keys
    from remediation.store.items import Delete
    return any(isinstance(a, Delete) and a.key.pk.startswith("A#")
               and a.key.sk.startswith((keys.SK_MEMBERSHIP, keys.SK_SESSION)) for a in actions)


def _raw(store, key):
    return store.items.get(key)


def test_item_delete_re_reads_when_an_identity_links_after_its_read(item_store):
    from store_contract import Acc, ItemHooks, _email, _sub
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    e, s = _email(), _sub()
    victim = acc.sign_in("github", _sub(), e, True, "V")
    fired = _interpose(store, _is_delete, lambda: acc.sign_in("google", s, e, True, "V"))
    acc.delete_account(victim.id)
    assert fired and h.identities(victim.id) == []
    assert acc.preauth().account_by_identity("google", s) is None
    assert acc.sign_in("google", s, e, True, "V").id != victim.id  # no orphan sentinel blocks the identity


def test_item_delete_re_reads_when_a_membership_is_added_after_its_read(item_store):
    from store_contract import Acc, ItemHooks, _email, _sub
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    e = _email()
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    tok = acc.invite(owner.personal_tenant_id, owner.id, e, "member")
    _interpose(store, _is_delete, lambda: acc.accept_invite(joiner.id, tok))
    acc.delete_account(joiner.id)
    assert h.memberships(joiner.id) == {}
    assert joiner.id not in h.tenant_members(owner.personal_tenant_id)


def test_item_join_between_core_and_cleanup_is_refused(item_store):
    from remediation.accounts.store import InviteInvalid
    from store_contract import Acc, ItemHooks, _email, _sub
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    e = _email()
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    tok = acc.invite(owner.personal_tenant_id, owner.id, e, "member")
    errors = []

    def join():
        try:
            acc.accept_invite(joiner.id, tok)
        except InviteInvalid as ex:
            errors.append(ex)

    fired = _interpose(store, _is_cleanup, join)
    acc.delete_account(joiner.id)
    assert fired and len(errors) == 1  # the profile is already deleted: nothing can be added behind the cleanup
    assert h.memberships(joiner.id) == {} and joiner.id not in h.tenant_members(owner.personal_tenant_id)


def test_item_set_role_re_checks_when_the_actor_is_demoted_after_its_read(item_store):
    from store_contract import Acc, ItemHooks, _org_with
    from remediation.accounts.store import Forbidden
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, owner, (admin, member) = _org_with(acc, ["admin", "member"])
    _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{member}",
               lambda: acc.set_role(t, owner, admin, "viewer"))
    with pytest.raises(Forbidden):  # the admin's own demotion landed first: the retry sees a viewer
        acc.set_role(t, admin, member, "viewer")
    assert h.role(t, member) == "member" and h.role(t, admin) == "viewer"


def test_item_last_two_owners_demoting_themselves_keep_one(item_store):
    from store_contract import Acc, ItemHooks, _org_with
    from remediation.accounts.store import Forbidden
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, a, (b,) = _org_with(acc, ["admin"])
    acc.set_role(t, a, b, "owner")
    # each demotes themself; only the tenant meta (v / owner_count > 1) links the two transactions
    _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{a}",
               lambda: acc.set_role(t, b, b, "member"))
    with pytest.raises(Forbidden):
        acc.set_role(t, a, a, "member")
    assert sorted([h.role(t, a), h.role(t, b)]) == ["member", "owner"] and not acc.is_frozen(t)


@pytest.mark.parametrize("resume", ["delete_again", "system_sweep"])
def test_item_delete_crash_after_core_leaves_nothing_dangling_and_resumes(item_store, resume):
    from remediation.accounts.store import AccountError
    from remediation.store import keys
    from remediation.store.scopes import SystemScope
    from store_contract import Acc, ItemHooks, _org_with, _sub
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, owner, (victim_id,) = _org_with(acc, ["admin"])
    s = _sub()
    victim = acc.sign_in("google", s, acc.get(victim_id).email, True, "V")
    assert victim.id == victim_id
    acc.create_org(victim_id, "mine")
    crashed = _crash_cleanup(store)
    with pytest.raises(Crash):
        acc.delete_account(victim_id)
    assert crashed
    # after the core: the account is gone and nothing global still points at it
    with pytest.raises(AccountError):
        acc.get(victim_id)
    assert h.identities(victim_id) == []
    assert _raw(store, keys.identity_sentinel_key("google", s)) is None
    assert _raw(store, keys.email_sentinel_key(victim.email.lower())) is None
    assert acc.preauth().account_by_email(victim.email) is None
    assert len(h.memberships(victim_id)) == 3  # cleanup has not run yet
    fresh = acc.sign_in("google", s, victim.email, True, "V")
    assert fresh.id != victim_id and fresh.reset_blocked_until is not None
    # resume
    if resume == "delete_again":
        with pytest.raises(AccountError):  # same answer as deleting a deleted account, but the cleanup finished
            acc.delete_account(victim_id)
    else:
        assert store.bind(SystemScope("deletions")).accounts.finish_deletions() >= 1
    assert h.memberships(victim_id) == {}
    assert victim_id not in h.tenant_members(t) and not acc.is_frozen(t)
    owned = [victim.personal_tenant_id]
    assert all(acc.is_frozen(o) for o in owned)
    assert [a for a, _ in h.audit_rows(f"account:{victim_id}", []) if a == "account.deleted"] == ["account.deleted"]
    assert store.bind(SystemScope("deletions")).accounts.finish_deletions() >= 0  # idempotent, nothing doubles
    assert not acc.is_frozen(t)


def test_item_last_live_owner_cannot_demote_while_a_deleted_owners_cleanup_is_pending(item_store):
    from remediation.accounts.store import Forbidden
    from store_contract import Acc, ItemHooks, _org_with
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, a, (b,) = _org_with(acc, ["admin"])
    acc.set_role(t, a, b, "owner")
    _crash_cleanup(store)
    with pytest.raises(Crash):
        acc.delete_account(b)
    assert h.role(t, b) == "owner"  # the deleted owner's membership is still there until cleanup
    with pytest.raises(Forbidden):
        acc.set_role(t, a, a, "member")
    assert h.role(t, a) == "owner" and not acc.is_frozen(t)


def test_item_owner_demotion_re_checks_when_the_other_owner_is_deleted_after_its_read(item_store):
    from remediation.accounts.store import Forbidden
    from store_contract import Acc, ItemHooks, _org_with
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, a, (b,) = _org_with(acc, ["admin"])
    acc.set_role(t, a, b, "owner")

    def delete_b_core_only():
        _crash_cleanup(store)
        with pytest.raises(Crash):
            acc.delete_account(b)

    fired = _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{a}", delete_b_core_only)
    with pytest.raises(Forbidden):  # b's profile was live at the read, deleted before the commit: re-read refuses
        acc.set_role(t, a, a, "member")
    assert fired and h.role(t, a) == "owner"


def test_item_deletion_audit_survives_a_crash_before_the_marker_is_removed(item_store):
    """The audit events are written before the deletion marker is removed: a crash in between keeps them, and the
    sweep then finishes (at-least-once audit, never lost)."""
    from remediation.store import keys
    from remediation.store.items import Update
    from remediation.store.scopes import SystemScope
    from store_contract import Acc, ItemHooks, _org_with
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, owner, (victim,) = _org_with(acc, ["admin"])
    real, crashed = store.items.write, []

    def write(action):
        if not crashed and isinstance(action, Update) and any(getattr(op, "attr", None) == "GSI1PK" for op in action.ops) \
                and action.key.pk == f"A#{victim}":
            crashed.append(True)
            raise Crash()
        return real(action)

    store.items.write = write
    with pytest.raises(Crash):
        acc.delete_account(victim)
    actions = lambda: [a for a, _ in h.audit_rows(f"account:{victim}", [])]  # noqa: E731
    assert "account.deleted" in actions() and "org.frozen" in actions()  # its personal org
    assert store.bind(SystemScope("deletions")).accounts.finish_deletions() >= 1
    assert "GSI1PK" not in store.items.get(keys.account_profile_key(victim))
    assert actions().count("account.deleted") >= 1 and h.memberships(victim) == {}


def test_item_promotion_re_checks_that_the_target_is_still_live(item_store):
    """A deletion core landing between set_role's read and its transaction must not let a deleted person be promoted
    (the target's live profile is checked in the same transaction)."""
    from remediation.accounts.store import AccountError
    from store_contract import Acc, ItemHooks, _org_with
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, a, (b,) = _org_with(acc, ["admin"])

    def delete_b_core_only():
        _crash_cleanup(store)
        with pytest.raises(Crash):
            acc.delete_account(b)

    fired = _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{b}", delete_b_core_only)
    with pytest.raises(AccountError):
        acc.set_role(t, a, b, "owner")
    assert fired and h.role(t, b) == "admin"


def test_item_delete_core_over_one_transaction_fails_closed(item_store):
    """Only the identities are bounded by one transaction (3 items each): 33 linked identities refuse deletion with
    StoreError before any write, and the account stays whole."""
    from remediation.store.errors import StoreError
    from store_contract import Acc, ItemHooks, _email, _sub
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    e = _email()
    aid = {acc.sign_in(f"p{i}", _sub(), e, True, "M").id for i in range(33)}.pop()
    with pytest.raises(StoreError, match="33 identities"):
        acc.delete_account(aid)
    assert acc.get(aid).id == aid and len(h.identities(aid)) == 33 and len(h.memberships(aid)) == 1
    assert acc.preauth().account_by_email(e).id == aid


def test_item_concurrent_finishers_apply_each_membership_once(item_store):
    """A sweep finishes the cleanup while the deleting call still holds its (now stale) batch: the stale batch must
    cancel on the person-side done-marker and re-read, never decrement an owner_count twice."""
    from remediation.store.scopes import SystemScope
    from store_contract import Acc, ItemHooks, _org_with
    store = item_store
    acc, h = Acc(store), ItemHooks("items", store)
    t, a, (b,) = _org_with(acc, ["admin"])
    acc.set_role(t, a, b, "owner")
    fired = _interpose(store, _is_cleanup, lambda: store.bind(SystemScope("deletions")).accounts.finish_deletions())
    acc.delete_account(b)
    assert fired and h.memberships(b) == {} and h.role(t, a) == "owner"
    assert not acc.is_frozen(t)  # owner_count went 2 -> 1 exactly once


def test_open_store_backends_and_unsupported_repos(monkeypatch):
    from remediation.store.errors import Unsupported
    from remediation.store.factory import PORTS, Repos, open_store
    from remediation.store.scopes import PreAuthScope
    from store_contract import SALT
    repos = open_store("memory", salt=SALT).bind(PreAuthScope())
    assert isinstance(repos, Repos) and repos.backend == "memory"
    assert set(PORTS) == {"accounts", "sessions", "tenants", "projects", "connections", "findings", "jobs", "approvals",
                          "ledger", "plans", "billing", "audit", "advisories", "sync_runs", "webhook_deliveries",
                          "rate_limits", "notifications", "blobs", "pats"}
    for port in PORTS:
        assert getattr(repos, port) is not None
    with pytest.raises(Unsupported):
        repos.connections.list("t")  # not on items yet (Task 43)
    with pytest.raises(ValueError):
        open_store("sqlite", salt=SALT)
    with pytest.raises(ValueError):
        open_store("memory")  # no salt
    monkeypatch.setenv("REMEDIATION_STORE", "memory")
    assert open_store(salt=SALT).bind(PreAuthScope()).backend == "memory"


def test_open_store_defaults_to_postgres(monkeypatch, db):
    from remediation.store.factory import open_store
    from remediation.store.postgres import PostgresStore
    from remediation.store.scopes import PreAuthScope, SystemScope, TenantScope
    from remediation.store.errors import ScopeViolation
    from store_contract import SALT
    monkeypatch.delenv("REMEDIATION_STORE", raising=False)
    store = open_store(db=db, salt=SALT)
    assert isinstance(store, PostgresStore)
    with pytest.raises(ScopeViolation):  # the legacy classes are wrapped too
        store.bind(TenantScope("t")).jobs.claim("w")
    with pytest.raises(ScopeViolation):
        store.bind(PreAuthScope()).ledger.status("someone")
    assert store.bind(SystemScope("x")).jobs.live_ids() is not None
