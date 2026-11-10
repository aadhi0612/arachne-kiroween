"""Entitlements against real Postgres: per-person plan limits, quota, features, membership and freeze checks."""
import datetime as dt
import uuid

import pytest
from sqlalchemy import create_engine, text

from remediation.accounts.store import AccountStore
from remediation.metering.entitlements import Entitlements
from remediation.metering.ledger import Ledger

SALT = b"ent-test-salt"
NOW = dt.datetime(2026, 10, 15, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture()
def acc(db):
    return AccountStore(db, SALT)


@pytest.fixture()
def led(db):
    return Ledger(db, SALT)


@pytest.fixture()
def ent(db, led, acc):
    return Entitlements(db, led, acc)


def _mk(acc, email=None):
    email = email or f"u{uuid.uuid4().hex[:10]}@example.com"
    return acc.sign_in("github", str(uuid.uuid4().int)[:12], email, True, "T")


def _set_plan(pg_urls, aid, code):
    e = create_engine(pg_urls[0])
    with e.begin() as c:
        c.execute(text("INSERT INTO account_plans(account_id, plan_code) VALUES (:a, :p)"), {"a": aid, "p": code})
    e.dispose()


def _repos(db, tenant, n):
    for _ in range(n):
        db.add_project(tenant, "p", f"o/{uuid.uuid4().hex[:8]}")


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


def test_metered_plan_blocked_at_allowance_with_payments_not_enabled(ent, led, acc, pg_urls):
    a = _mk(acc)
    _set_plan(pg_urls, a.id, "weaver")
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


def test_repo_limit_enforced_at_three(ent, acc, db):
    a = _mk(acc)
    t = a.personal_tenant_id
    _repos(db, t, 2)
    assert ent.can(a.id, "connect_repo", tenant_id=t).allowed
    _repos(db, t, 1)
    d = ent.can(a.id, "connect_repo", tenant_id=t)
    assert (d.allowed, d.code) == (False, "repo_limit") and d.detail["limit"] == 3


def test_repo_count_spans_all_owned_orgs(ent, acc, db):
    a = _mk(acc)
    org = acc.create_org(a.id, "second")
    _repos(db, a.personal_tenant_id, 2)
    _repos(db, org, 1)
    d = ent.can(a.id, "connect_repo", tenant_id=org)
    assert (d.allowed, d.code) == (False, "repo_limit")


def test_repos_in_orgs_owned_by_others_do_not_count(ent, acc, db):
    owner, guest = _mk(acc), _mk(acc)
    org = acc.create_org(owner.id, "o")
    tok = acc.invite(org, owner.id, guest.email, "member")
    acc.accept_invite(guest.id, tok)
    _repos(db, org, 3)
    assert ent.can(guest.id, "connect_repo", tenant_id=guest.personal_tenant_id).allowed


def _email():
    return f"i{uuid.uuid4().hex[:10]}@example.com"


def _owner_sql(pg_urls, sql, **kw):
    e = create_engine(pg_urls[0])
    with e.begin() as c:
        c.execute(text(sql), kw)
    e.dispose()


def test_solo_hatchling_owner_cannot_invite(ent, acc):
    a = _mk(acc)
    d = ent.can(a.id, "invite_member", tenant_id=a.personal_tenant_id)
    assert (d.allowed, d.code) == (False, "seat_limit") and d.detail["used"] == 1 and d.detail["limit"] == 1


def test_warden_allows_invites_until_its_limit(ent, acc, pg_urls, db):
    a = _mk(acc)
    _set_plan(pg_urls, a.id, "warden")
    with db.system() as c:
        limit = c.execute(text("SELECT seat_limit FROM plans WHERE code='warden'")).scalar()
    t = a.personal_tenant_id
    for _ in range(limit - 1):  # the owner already holds one seat
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed
        acc.invite(t, a.id, _email(), "member")
    d = ent.can(a.id, "invite_member", tenant_id=t)
    assert (d.allowed, d.code) == (False, "seat_limit")


def test_pending_invite_counts_and_accepted_not_double_counted(ent, acc, pg_urls):
    a, g = _mk(acc), _mk(acc)
    _set_plan(pg_urls, a.id, "weaver")
    _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 3 WHERE code = 'weaver'")
    try:
        t = a.personal_tenant_id
        tok = acc.invite(t, a.id, g.email, "member")
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed  # owner + pending = 2 < 3
        acc.accept_invite(g.id, tok)  # pending became a member: still 2 seats
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed
        acc.invite(t, a.id, _email(), "member")
        assert ent.can(a.id, "invite_member", tenant_id=t).code == "seat_limit"  # 3
    finally:
        _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 1 WHERE code = 'weaver'")


def test_expired_invite_not_counted(ent, acc, pg_urls):
    a = _mk(acc)
    _set_plan(pg_urls, a.id, "weaver")
    t = a.personal_tenant_id
    acc.invite(t, a.id, _email(), "member")
    assert ent.can(a.id, "invite_member", tenant_id=t).code == "seat_limit"  # weaver limit 1: owner + pending
    _owner_sql(pg_urls, "UPDATE invitations SET expires_at = now() - interval '1 day' WHERE tenant_id = :t", t=t)
    _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 2 WHERE code = 'weaver'")
    try:
        assert ent.can(a.id, "invite_member", tenant_id=t).allowed  # 1 seat used, expired invite ignored
    finally:
        _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 1 WHERE code = 'weaver'")


def test_person_in_two_owned_orgs_and_repeat_invites_count_once(ent, acc, pg_urls):
    a, g = _mk(acc), _mk(acc)
    _set_plan(pg_urls, a.id, "weaver")
    _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 3 WHERE code = 'weaver'")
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
        _owner_sql(pg_urls, "UPDATE plans SET seat_limit = 1 WHERE code = 'weaver'")


def test_set_mode_auto_locked_on_hatchling_allowed_on_warden(ent, acc, pg_urls):
    h, w = _mk(acc), _mk(acc)
    _set_plan(pg_urls, w.id, "warden")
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


def test_metered_plan_without_a_subscription_is_quota_exhausted_once_payments_are_enabled(ent, led, acc, pg_urls):
    a = _mk(acc)
    _set_plan(pg_urls, a.id, "weaver")
    for _ in range(25):
        j = str(uuid.uuid4()); led.reserve(a.id, j, NOW); led.consume(a.id, j, NOW)
    ent.payments_enabled = True
    assert ent.can(a.id, "submit_job", now=NOW).code == "quota_exhausted"      # paying customers: see test_billing_service
