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
