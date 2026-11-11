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


# Item backend only: deterministic interleavings the thread races above can only hit by chance ------------------------
def _item_store():
    from remediation.store.factory import open_store
    from store_contract import SALT
    return open_store("memory", salt=SALT)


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


def _is_delete(actions):
    from remediation.store.items import Update
    return isinstance(actions[0], Update) and any(getattr(op, "attr", None) == "deleted_at" for op in actions[0].ops)


def test_item_delete_re_reads_when_an_identity_links_after_its_read():
    from store_contract import Acc, ItemHooks, _email, _sub
    store = _item_store()
    acc, h = Acc(store), ItemHooks("memory", store)
    e, s = _email(), _sub()
    victim = acc.sign_in("github", _sub(), e, True, "V")
    fired = _interpose(store, _is_delete, lambda: acc.sign_in("google", s, e, True, "V"))
    acc.delete_account(victim.id)
    assert fired and h.identities(victim.id) == []
    assert acc.preauth().account_by_identity("google", s) is None
    assert acc.sign_in("google", s, e, True, "V").id != victim.id  # no orphan sentinel blocks the identity


def test_item_delete_re_reads_when_a_membership_is_added_after_its_read():
    from store_contract import Acc, ItemHooks, _email, _sub
    store = _item_store()
    acc, h = Acc(store), ItemHooks("memory", store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    e = _email()
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    tok = acc.invite(owner.personal_tenant_id, owner.id, e, "member")
    _interpose(store, _is_delete, lambda: acc.accept_invite(joiner.id, tok))
    acc.delete_account(joiner.id)
    assert h.memberships(joiner.id) == {}
    assert joiner.id not in h.tenant_members(owner.personal_tenant_id)


def test_item_set_role_re_checks_when_the_actor_is_demoted_after_its_read():
    from store_contract import Acc, ItemHooks, _org_with
    from remediation.accounts.store import Forbidden
    store = _item_store()
    acc, h = Acc(store), ItemHooks("memory", store)
    t, owner, (admin, member) = _org_with(acc, ["admin", "member"])
    _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{member}",
               lambda: acc.set_role(t, owner, admin, "viewer"))
    with pytest.raises(Forbidden):  # the admin's own demotion landed first: the retry sees a viewer
        acc.set_role(t, admin, member, "viewer")
    assert h.role(t, member) == "member" and h.role(t, admin) == "viewer"


def test_item_last_two_owners_demoting_themselves_keep_one():
    from store_contract import Acc, ItemHooks, _org_with
    from remediation.accounts.store import Forbidden
    store = _item_store()
    acc, h = Acc(store), ItemHooks("memory", store)
    t, a, (b,) = _org_with(acc, ["admin"])
    acc.set_role(t, a, b, "owner")
    # each demotes themself; only the tenant meta (v / owner_count > 1) links the two transactions
    _interpose(store, lambda acts: len(acts) >= 3 and acts[0].key.sk == f"MEM#{a}",
               lambda: acc.set_role(t, b, b, "member"))
    with pytest.raises(Forbidden):
        acc.set_role(t, a, a, "member")
    assert sorted([h.role(t, a), h.role(t, b)]) == ["member", "owner"] and not acc.is_frozen(t)


def test_open_store_backends_and_unsupported_repos(monkeypatch):
    from remediation.store.errors import Unsupported
    from remediation.store.factory import PORTS, Repos, open_store
    from remediation.store.scopes import PreAuthScope
    from store_contract import SALT
    repos = open_store("memory", salt=SALT).bind(PreAuthScope())
    assert isinstance(repos, Repos) and repos.backend == "memory"
    assert set(PORTS) == {"accounts", "sessions", "tenants", "projects", "connections", "findings", "jobs", "approvals",
                          "ledger", "plans", "billing", "audit", "advisories", "sync_runs", "webhook_deliveries",
                          "rate_limits", "notifications", "blobs"}
    for port in PORTS:
        assert getattr(repos, port) is not None
    with pytest.raises(Unsupported):
        repos.jobs.enqueue("t", "p", "k")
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
