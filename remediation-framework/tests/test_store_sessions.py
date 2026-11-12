"""SessionRepo and RateLimiter port contract over every backend: Postgres (transitional adapter), the in-memory item
engine and DynamoDB Local. The cases live in store_contract.py; this module only parametrises them."""
import pytest

from store_contract import SESSION_CASES, run_sessions_contract, store_backend  # noqa: F401  (fixture)


@pytest.mark.parametrize("name", sorted(SESSION_CASES))
def test_sessions_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    SESSION_CASES[name](store, hooks)


def test_run_sessions_contract_runs_every_case(store_backend):  # noqa: F811
    run_sessions_contract(*store_backend)


# Item backends only: sessions racing an account deletion (the deletion core does not touch sessions) ---------------
@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_store(request):
    from remediation.store.factory import open_store
    from store_contract import SALT
    if request.param == "memory":
        return open_store("memory", salt=SALT)
    return open_store("dynamodb", client=request.getfixturevalue("dynamodb_local").client, env="local", salt=SALT)


def _before_first(store, when, fn):
    real, fired = store.items.transact, []

    def transact(actions, token=None):
        if not fired and when(actions):
            fired.append(fn())
        return real(actions, token)

    store.items.transact = transact
    return fired


def _is_core(actions):
    return any(getattr(op, "attr", None) == "deleted_at" for op in getattr(actions[0], "ops", []))


def _is_cleanup(actions):
    from remediation.store import keys
    from remediation.store.items import Delete
    return any(isinstance(a, Delete) and a.key.pk.startswith("A#")
               and a.key.sk.startswith((keys.SK_MEMBERSHIP, keys.SK_SESSION)) for a in actions)


def test_item_session_created_during_deletion_core_is_swept(item_store):
    from remediation.accounts.sessions import hash_session_id
    from store_contract import Acc, ItemHooks, Ses, _person
    acc, ses, h = Acc(item_store), Ses(item_store), ItemHooks("items", item_store)
    a = _person(item_store)
    fired = _before_first(item_store, _is_core, lambda: ses.create(a.id)[0])
    acc.delete_account(a.id)
    raw = fired[0]
    assert ses.lookup(raw) is None and not h.session_stored(a.id, hash_session_id(raw))


def test_item_session_create_between_core_and_cleanup_is_refused(item_store):
    from remediation.accounts.store import AccountError
    from store_contract import Acc, ItemHooks, Ses, _person
    acc, ses, h = Acc(item_store), Ses(item_store), ItemHooks("items", item_store)
    a = _person(item_store)

    def create():
        with pytest.raises(AccountError):
            ses.create(a.id)
        return True

    fired = _before_first(item_store, _is_cleanup, create)
    acc.delete_account(a.id)
    assert fired == [True] and h.session_text(a.id) == "[[], []]"


class Crash(Exception):
    pass


def _crash_first_cleanup(store):
    real, crashed = store.items.transact, []

    def transact(actions, token=None):
        if not crashed and _is_cleanup(actions):
            crashed.append(True)
            raise Crash()
        return real(actions, token)

    store.items.transact = transact
    return crashed


def test_item_lookup_refuses_a_dead_persons_session_while_cleanup_is_pending(item_store):
    """After the deletion core, before the cleanup (crash), the session items still exist: only lookup's live-profile
    re-check keeps them from authenticating (spec 1.3)."""
    from remediation.accounts.sessions import hash_session_id
    from remediation.auth import AuthError
    from store_contract import Acc, ItemHooks, Ses, _person
    acc, ses, h = Acc(item_store), Ses(item_store), ItemHooks("items", item_store)
    a = _person(item_store)
    raw, _ = ses.create(a.id)
    _crash_first_cleanup(item_store)
    with pytest.raises(Crash):
        acc.delete_account(a.id)
    assert h.session_stored(a.id, hash_session_id(raw))  # not swept yet
    assert ses.lookup(raw) is None
    for header in (None, a.personal_tenant_id):
        with pytest.raises(AuthError):
            ses.principal(a.id, header)


def test_item_session_create_retries_a_cancelled_transaction(item_store):
    """A concurrent profile write cancels create's live-profile Check on DynamoDB; create retries (bounded) instead of
    surfacing TransactionConflict, and gives up with Busy."""
    from remediation.store.errors import Busy, TransactionConflict
    from store_contract import Ses, _person
    ses, a = Ses(item_store), _person(item_store)
    real, calls = item_store.items.transact, []

    def flaky(limit):
        def transact(actions, token=None):
            if any(a.key.pk.startswith("SESS#") for a in actions):
                calls.append(True)
                if len(calls) <= limit:
                    raise TransactionConflict(["TransactionConflict", None, None])
            return real(actions, token)
        return transact

    item_store.items.transact = flaky(2)
    raw, _ = ses.create(a.id)
    assert len(calls) == 3 and ses.lookup(raw) is not None
    calls.clear()
    item_store.items.transact = flaky(1000)
    with pytest.raises(Busy):
        ses.create(a.id)
