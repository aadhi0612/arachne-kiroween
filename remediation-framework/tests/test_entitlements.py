"""Entitlements on every storage backend (Postgres adapter, in-memory items, DynamoDB Local): per-person plan limits,
quota, features, membership and freeze checks. `Entitlements(store)` binds the narrowest scope per read itself; the
fixtures below give each backend the same arrangement surface (store_contract hooks), so the scenarios run unchanged."""
import datetime as dt
import uuid

import pytest

from remediation.metering.entitlements import Entitlements
from remediation.store.scopes import PersonScope
from store_contract import Acc, Led, store_backend  # noqa: F401  (fixture)

NOW = dt.datetime(2026, 10, 15, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture()
def world(store_backend):  # noqa: F811
    store, hooks = store_backend
    hooks.seed_plans()
    return store, hooks


@pytest.fixture()
def hooks(world):
    return world[1]


@pytest.fixture()
def acc(world):
    return Acc(world[0])


@pytest.fixture()
def led(world):
    return Led(world[0])


@pytest.fixture()
def ent(world):
    return Entitlements(world[0])


def _mk(acc, email=None):
    email = email or f"u{uuid.uuid4().hex[:10]}@example.com"
    return acc.sign_in("github", str(uuid.uuid4().int)[:12], email, True, "T")


def _set_plan(hooks, aid, code):
    hooks.plant_plan_only(aid, code)


def _repos(hooks, tenant, n):
    for _ in range(n):
        hooks.add_project(tenant)


def _use_up(led, aid, n=3):
    for _ in range(n):
        j = str(uuid.uuid4())
        led.reserve(aid, j, NOW)
        led.consume(aid, j, NOW)


def test_hatchling_exhausted_submit_denied_with_reset(ent, led, acc):
    a = _mk(acc)
    assert ent.can(a.id, "submit_job", tenant_id=a.personal_tenant_id, now=NOW).allowed
    _use_up(led, a.id)
    d = ent.can(a.id, "submit_job", tenant_id=a.personal_tenant_id, now=NOW)
    assert (d.allowed, d.code) == (False, "quota_exhausted")
    assert d.detail["resets_at"] == dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)
    assert d.detail["options"] == ["upgrade", "request_more", "wait"]


def test_metered_plan_blocked_at_allowance_with_payments_not_enabled(ent, led, acc, hooks):
    a = _mk(acc)
    _set_plan(hooks, a.id, "weaver")
    assert ent.can(a.id, "submit_job", now=NOW).allowed
    for _ in range(25):
        j = str(uuid.uuid4()); led.reserve(a.id, j, NOW); led.consume(a.id, j, NOW)
    d = ent.can(a.id, "submit_job", now=NOW)
    assert (d.allowed, d.code) == (False, "payments_not_enabled")
    assert d.detail["options"] == ["upgrade", "request_more", "wait"] and "resets_at" in d.detail


def test_open_pr_allowed_even_when_exhausted(ent, led, acc):
    a = _mk(acc)
    _use_up(led, a.id)
    assert ent.can(a.id, "open_pr", tenant_id=a.personal_tenant_id, now=NOW).allowed


def test_repo_limit_enforced_at_three(ent, acc, hooks):
    a = _mk(acc)
    t = a.personal_tenant_id
    _repos(hooks, t, 2)
    assert ent.can(a.id, "connect_repo", tenant_id=t).allowed
    _repos(hooks, t, 1)
    d = ent.can(a.id, "connect_repo", tenant_id=t)
    assert (d.allowed, d.code) == (False, "repo_limit") and d.detail["limit"] == 3


def test_repo_count_spans_all_owned_orgs(ent, acc, hooks):
    a = _mk(acc)
    org = acc.create_org(a.id, "second")
    _repos(hooks, a.personal_tenant_id, 2)
    _repos(hooks, org, 1)
    d = ent.can(a.id, "connect_repo", tenant_id=org)
    assert (d.allowed, d.code) == (False, "repo_limit")


def test_repos_in_orgs_owned_by_others_do_not_count(ent, acc, hooks):
    owner, guest = _mk(acc), _mk(acc)
    org = acc.create_org(owner.id, "o")
    tok = acc.invite(org, owner.id, guest.email, "member")
    acc.accept_invite(guest.id, tok)
    _repos(hooks, org, 3)
    assert ent.can(guest.id, "connect_repo", tenant_id=guest.personal_tenant_id).allowed


def _email():
    return f"i{uuid.uuid4().hex[:10]}@example.com"




def test_solo_hatchling_owner_cannot_invite(ent, acc):
    a = _mk(acc)
    d = ent.can(a.id, "invite_member", tenant_id=a.personal_tenant_id)
    assert (d.allowed, d.code) == (False, "seat_limit") and d.detail["used"] == 1 and d.detail["limit"] == 1


def test_warden_allows_invites_until_its_limit(ent, acc, hooks, world):
    a = _mk(acc)
    _set_plan(hooks, a.id, "warden")
    limit = world[0].bind(PersonScope(a.id)).plans.get("warden")["seat_limit"]
    t = a.personal_tenant_id
    for _ in range(limit - 1):  # the owner already holds one seat
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed
        acc.invite(t, a.id, _email(), "member")
    d = ent.can(a.id, "invite_member", tenant_id=t)
    assert (d.allowed, d.code) == (False, "seat_limit")


def test_pending_invite_counts_and_accepted_not_double_counted(ent, acc, hooks):
    a, g = _mk(acc), _mk(acc)
    _set_plan(hooks, a.id, "weaver")
    hooks.set_seat_limit("weaver", 3)
    try:
        t = a.personal_tenant_id
        tok = acc.invite(t, a.id, g.email, "member")
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed  # owner + pending = 2 < 3
        acc.accept_invite(g.id, tok)  # pending became a member: still 2 seats
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed
        acc.invite(t, a.id, _email(), "member")
        assert ent.can(a.id, "invite_member", tenant_id=t).code == "seat_limit"  # 3
    finally:
        hooks.set_seat_limit("weaver", 1)


def test_expired_invite_not_counted(ent, acc, hooks):
    a = _mk(acc)
    _set_plan(hooks, a.id, "weaver")
    t = a.personal_tenant_id
    acc.invite(t, a.id, _email(), "member")
    assert ent.can(a.id, "invite_member", tenant_id=t).code == "seat_limit"  # weaver limit 1: owner + pending
    hooks.expire_invites(t)
    hooks.set_seat_limit("weaver", 2)
    try:
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed  # 1 seat used, expired invite ignored
    finally:
        hooks.set_seat_limit("weaver", 1)


def test_person_in_two_owned_orgs_and_repeat_invites_count_once(ent, acc, hooks):
    a, g = _mk(acc), _mk(acc)
    _set_plan(hooks, a.id, "weaver")
    hooks.set_seat_limit("weaver", 3)
    try:
        org = acc.create_org(a.id, "second")
        for t in (a.personal_tenant_id, org):
            acc.accept_invite(g.id, acc.invite(t, a.id, g.email, "member"))
        dup = _email()
        acc.invite(a.personal_tenant_id, a.id, dup, "member")
        acc.invite(org, a.id, dup, "member")
        acc.invite(org, a.id, g.email, "viewer")  # member also invited again: not a new seat
        # owner + g (in both orgs) + dup (invited twice) = 3
        d = ent.can(a.id, "invite_member", tenant_id=org)
        assert (d.code, d.detail["used"]) == ("seat_limit", 3)
    finally:
        hooks.set_seat_limit("weaver", 1)


def test_set_mode_auto_locked_on_hatchling_allowed_on_warden(ent, acc, hooks):
    h, w = _mk(acc), _mk(acc)
    _set_plan(hooks, w.id, "warden")
    d = ent.can(h.id, "set_mode_auto", tenant_id=h.personal_tenant_id)
    assert (d.allowed, d.code) == (False, "feature_locked")
    assert ent.can(w.id, "set_mode_auto", tenant_id=w.personal_tenant_id).allowed


def test_not_a_member_denied(ent, acc):
    a, b = _mk(acc), _mk(acc)
    for action in ("connect_repo", "submit_job", "open_pr", "set_mode_auto", "invite_member"):
        assert ent.can(a.id, action, tenant_id=b.personal_tenant_id).code == "not_a_member"


def test_frozen_org_denied(ent, acc):
    owner, guest = _mk(acc), _mk(acc)
    org = acc.create_org(owner.id, "o")
    acc.accept_invite(guest.id, acc.invite(org, owner.id, guest.email, "admin"))
    acc.delete_account(owner.id)
    for action in ("submit_job", "open_pr", "connect_repo"):
        assert ent.can(guest.id, action, tenant_id=org).code == "org_frozen"


def test_allowance_shared_across_email_variants(ent, led, acc):
    base = f"u{uuid.uuid4().hex[:8]}"
    a = _mk(acc, f"{base}@example.com")
    b = _mk(acc, f"{base}+two@example.com")
    _use_up(led, a.id)
    assert ent.can(b.id, "submit_job", now=NOW).code == "quota_exhausted"


def test_unknown_action_rejected(ent, acc):
    with pytest.raises(ValueError):
        ent.can(_mk(acc).id, "nope")


def test_metered_plan_without_a_subscription_is_quota_exhausted_once_payments_are_enabled(ent, led, acc, hooks):
    a = _mk(acc)
    _set_plan(hooks, a.id, "weaver")
    for _ in range(25):
        j = str(uuid.uuid4()); led.reserve(a.id, j, NOW); led.consume(a.id, j, NOW)
    ent.payments_enabled = True
    assert ent.can(a.id, "submit_job", now=NOW).code == "quota_exhausted"      # paying customers: see test_billing_service
