import datetime as dt
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from remediation.accounts.identity import identity_key_hash
from remediation.accounts.store import AccountError, AccountStore, Forbidden, InviteInvalid, SignInRefused

SALT = b"test-salt"
UTC = dt.timezone.utc


@pytest.fixture()
def acc(db):
    return AccountStore(db, SALT)


def _email(tag="u"):
    return f"{tag}-{uuid.uuid4().hex[:10]}@example.com"


def _sub():
    return str(uuid.uuid4().int)[:12]


def _memberships(db, aid):
    with db.account(aid) as c:
        return {str(r[0]): r[1] for r in c.execute(text("SELECT tenant_id, role FROM memberships"))}


def _role(db, tid, aid):
    with db.tenant(tid) as c:
        return c.execute(text("SELECT role FROM memberships WHERE account_id=:a"), {"a": aid}).scalar()


# ---- sign-in

def test_same_email_two_providers_one_account(acc, db):
    e = _email()
    a = acc.sign_in("github", _sub(), e, True, "A")
    b = acc.sign_in("google", _sub(), e.upper(), True, "A")
    assert a.id == b.id
    with db.account(a.id) as c:
        assert {r[0] for r in c.execute(text("SELECT provider FROM identities"))} == {"github", "google"}
    assert len(_memberships(db, a.id)) == 1  # linking does not create a second personal org


def test_linking_uses_exact_email_case_insensitive(acc):
    local = f"jo{uuid.uuid4().hex[:8]}"
    a = acc.sign_in("github", _sub(), f"{local}@gmail.com", True, "J")
    assert acc.sign_in("google", _sub(), f" {local.upper()}@Gmail.com ", True, "J").id == a.id
    # dedup variants are different mailboxes for linking purposes
    assert acc.sign_in("google", _sub(), f"{local[0]}.{local[1:]}@gmail.com", True, "J").id != a.id
    assert acc.sign_in("gitlab", _sub(), f"{local}+x@googlemail.com", True, "J").id != a.id


def test_plus_tag_does_not_link_or_accept_but_shares_allowance_key(acc, db):
    base = f"bob{uuid.uuid4().hex[:8]}"
    bob = acc.sign_in("github", _sub(), f"{base}@corp.com", True, "Bob")
    tagged = acc.sign_in("google", _sub(), f"{base}+x@corp.com", True, "Bob")
    assert tagged.id != bob.id
    assert tagged.email_norm == bob.email_norm  # same dedup key
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    tok = acc.invite(owner.personal_tenant_id, owner.id, f"{base}@corp.com", "member")
    with pytest.raises(InviteInvalid):
        acc.accept_invite(tagged.id, tok)
    assert _role(db, owner.personal_tenant_id, tagged.id) is None
    assert acc.accept_invite(bob.id, tok) == owner.personal_tenant_id
    # deleting bob@ tombstones the dedup email key, which blocks a fresh bob+y@ sign-up this month
    acc.delete_account(bob.id)
    assert acc.sign_in("gitlab", _sub(), f"{base}+y@corp.com", True, "Bob").reset_blocked_until is not None


def test_same_identity_signs_in_to_same_account(acc):
    s, e = _sub(), _email()
    assert acc.sign_in("github", s, e, True, "A").id == acc.sign_in("github", s, e, True, "A").id


def test_unverified_email_refused(acc):
    with pytest.raises(SignInRefused):
        acc.sign_in("github", _sub(), _email(), False, "A")


def test_disposable_email_refused(acc):
    with pytest.raises(SignInRefused):
        acc.sign_in("github", _sub(), "x@mailinator.com", True, "A")


@pytest.mark.parametrize("email", ["@example.com", "+tag@example.com", "no-at-sign", "", "a@"])
def test_malformed_email_refused(acc, email):
    with pytest.raises(SignInRefused):
        acc.sign_in("github", _sub(), email, True, "A")


def test_first_login_creates_personal_org(acc, db):
    a = acc.sign_in("github", _sub(), _email(), True, "Ada")
    assert a.reset_blocked_until is None
    ms = _memberships(db, a.id)
    assert list(ms.values()) == ["owner"]
    assert a.personal_tenant_id == next(iter(ms))
    with db.tenant(a.personal_tenant_id) as c:
        assert c.execute(text("SELECT count(*) FROM tenants")).scalar() == 1
        assert c.execute(text("SELECT count(*) FROM memberships")).scalar() == 1
    with db.tenant(a.personal_tenant_id) as c:  # audit_log is read under the event's tenant scope
        acts = [r[0] for r in c.execute(text("SELECT action FROM audit_log WHERE actor=:a"), {"a": f"account:{a.id}"})]
    assert "account.created" in acts


def test_audit_never_holds_email_or_token(acc, db):
    e = _email("secretmail")
    a = acc.sign_in("github", _sub(), e, True, "A")
    acc.sign_in("google", _sub(), e, True, "A")  # link event (no tenant)
    tok = acc.invite(a.personal_tenant_id, a.id, _email("secretmail"), "member")
    acc.delete_account(a.id)
    rows = []
    for scope in (db.system(), db.tenant(a.personal_tenant_id)):
        with scope as c:
            rows += [r[0] for r in c.execute(text("SELECT action || detail::text || coalesce(resource,'') FROM audit_log "
                                                  "WHERE actor=:a"), {"a": f"account:{a.id}"})]
    assert len(rows) >= 5 and not any("secretmail" in r or tok in r for r in rows)


# ---- orgs and roles

def test_create_org_owner_membership(acc, db):
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    t = acc.create_org(a.id, f"org-{uuid.uuid4()}")
    assert _role(db, t, a.id) == "owner"
    assert len(_memberships(db, a.id)) == 2


def test_org_names_are_per_owner_labels(acc, db):
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    b = acc.sign_in("github", _sub(), _email(), True, "B")
    ta, tb = acc.create_org(a.id, "Acme"), acc.create_org(b.id, "Acme")
    assert ta != tb
    assert acc.create_org(a.id, "Acme") != ta  # the same owner may reuse a label too
    assert tb not in _memberships(db, a.id) and ta not in _memberships(db, b.id)
    with db.tenant(ta) as c:
        assert [str(r[0]) for r in c.execute(text("SELECT id FROM tenants"))] == [ta]
        assert {str(r[0]) for r in c.execute(text("SELECT account_id FROM memberships"))} == {a.id}


def _org_with(acc, roles):
    """Owner + one account per extra role, joined through real invitations."""
    owner = acc.sign_in("github", _sub(), _email("own"), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    people = []
    for r in roles:
        e = _email(r)
        p = acc.sign_in("github", _sub(), e, True, r)
        acc.accept_invite(p.id, acc.invite(t, owner.id, e, r))
        people.append(p.id)
    return t, owner.id, people


def test_last_owner_cannot_be_demoted(acc, db):
    t, owner, (admin,) = _org_with(acc, ["admin"])
    with pytest.raises(Forbidden):
        acc.set_role(t, owner, owner, "admin")
    assert _role(db, t, owner) == "owner"
    acc.set_role(t, owner, admin, "owner")
    acc.set_role(t, owner, owner, "member")  # now there is another owner
    assert _role(db, t, owner) == "member"
    with pytest.raises(Forbidden):
        acc.set_role(t, admin, admin, "viewer")  # the remaining sole owner


def test_set_role_requires_admin(acc, db):
    t, owner, (admin, member) = _org_with(acc, ["admin", "member"])
    with pytest.raises(Forbidden):
        acc.set_role(t, member, admin, "viewer")
    with pytest.raises(Forbidden):
        acc.set_role(t, member, member, "admin")  # no self-promotion
    with pytest.raises(Forbidden):
        acc.set_role(t, admin, owner, "member")  # admins cannot touch owners
    with pytest.raises(Forbidden):
        acc.set_role(t, admin, member, "owner")  # nor create them
    acc.set_role(t, admin, member, "viewer")
    assert _role(db, t, member) == "viewer"
    with pytest.raises(AccountError):
        acc.set_role(t, owner, member, "root")


def test_outsider_cannot_set_role_or_invite(acc):
    t, owner, (member,) = _org_with(acc, ["member"])
    outsider = acc.sign_in("github", _sub(), _email(), True, "X")
    with pytest.raises(Forbidden):
        acc.set_role(t, outsider.id, member, "viewer")
    with pytest.raises(Forbidden):
        acc.invite(t, outsider.id, _email(), "member")
    with pytest.raises(Forbidden):
        acc.invite(t, member, _email(), "member")


# ---- invitations

def test_invite_token_single_use_and_expires(acc, db):
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("inv")
    bob = acc.sign_in("google", _sub(), e, True, "Bob")
    tok = acc.invite(t, owner.id, e, "member")
    with db.tenant(t) as c:  # stored as hash only
        assert c.execute(text("SELECT count(*) FROM invitations WHERE token_hash=:x"), {"x": tok}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM invitations")).scalar() == 1
    assert acc.accept_invite(bob.id, tok) == t
    assert _role(db, t, bob.id) == "member"
    with pytest.raises(InviteInvalid):  # single use
        acc.accept_invite(bob.id, tok)

    e2 = _email("late")
    carol = acc.sign_in("google", _sub(), e2, True, "Carol")
    tok2 = acc.invite(t, owner.id, e2, "viewer")
    with db.tenant(t) as c:
        c.execute(text("UPDATE invitations SET expires_at = now() - interval '1 second' WHERE accepted_at IS NULL"))
    with pytest.raises(InviteInvalid):
        acc.accept_invite(carol.id, tok2)
    assert _role(db, t, carol.id) is None


def test_invite_bound_to_invited_email(acc, db):
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("right")
    tok = acc.invite(t, owner.id, e, "admin")
    mallory = acc.sign_in("github", _sub(), _email("wrong"), True, "M")
    with pytest.raises(InviteInvalid):
        acc.accept_invite(mallory.id, tok)
    assert _role(db, t, mallory.id) is None
    right = acc.sign_in("github", _sub(), e, True, "R")
    assert acc.accept_invite(right.id, tok) == t  # mismatch did not burn the token
    assert _role(db, t, right.id) == "admin"


def test_invite_does_not_demote_existing_member(acc, db):
    t, owner, (admin,) = _org_with(acc, ["admin"])
    with db.account(admin) as c:
        e = c.execute(text("SELECT email FROM accounts")).scalar()
    acc.accept_invite(admin, acc.invite(t, owner, e, "viewer"))
    assert _role(db, t, admin) == "admin"


def test_invite_bad_role_refused(acc):
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    with pytest.raises(AccountError):
        acc.invite(owner.personal_tenant_id, owner.id, _email(), "owner")


# ---- deletion and tombstones

def _first_of_next_month(now):
    return (now.replace(day=28) + dt.timedelta(days=4)).replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def test_delete_then_resignup_keeps_tombstone(acc, db):
    s, e = _sub(), _email("del")
    a = acc.sign_in("github", s, e, True, "A")
    acc.delete_account(a.id)
    now = dt.datetime.now(UTC)
    period = now.date().replace(day=1)
    with db.system() as c:
        for k in (identity_key_hash("github", s, "", SALT), identity_key_hash("email", "", e.lower(), SALT)):
            assert c.execute(text("SELECT period FROM identity_tombstones WHERE key_hash=:k"), {"k": k}).scalar() == period
    b = acc.sign_in("github", s, e, True, "A")
    assert b.id != a.id
    assert b.reset_blocked_until == _first_of_next_month(now)
    # same email via another provider is also caught
    c2 = acc.sign_in("google", _sub(), e, True, "A")
    assert c2.id == b.id and c2.reset_blocked_until == _first_of_next_month(now)


def test_delete_tombstone_by_email_alone(acc):
    e = _email("em")
    a = acc.sign_in("github", _sub(), e, True, "A")
    acc.delete_account(a.id)
    assert acc.sign_in("gitlab", _sub(), e, True, "A").reset_blocked_until is not None


def test_delete_scrubs_account_and_freezes_sole_owner_orgs(acc, db):
    t, owner, (member,) = _org_with(acc, ["member"])
    with db.account(owner) as c:
        personal = [str(r[0]) for r in c.execute(text("SELECT tenant_id FROM memberships"))]
    acc.delete_account(owner)
    with db.account(owner) as c:
        row = c.execute(text("SELECT email, email_norm, display_name, deleted_at FROM accounts")).one()
        assert row.deleted_at is not None and "@" not in row.email_norm and row.email == "" and row.display_name is None
        assert c.execute(text("SELECT count(*) FROM identities")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM memberships")).scalar() == 0
    assert set(personal) >= {t}
    assert acc.is_frozen(t)
    with pytest.raises(Forbidden):  # frozen: the remaining member cannot be given ownership or invite
        acc.invite(t, member, _email(), "member")
    with pytest.raises(AccountError):
        acc.delete_account(owner)  # already deleted


def test_delete_keeps_org_with_other_owner_live(acc):
    t, owner, (co,) = _org_with(acc, ["admin"])
    acc.set_role(t, owner, co, "owner")
    acc.delete_account(owner)
    assert not acc.is_frozen(t)
    acc.invite(t, co, _email(), "member")


def test_purge_expired_tombstones(acc, db):
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    acc.delete_account(a.id)
    old = f"old-{uuid.uuid4()}"
    with db.system() as c:
        c.execute(text("INSERT INTO identity_tombstones(key_hash, period) VALUES (:k, date '2000-01-01')"), {"k": old})
    now = dt.datetime.now(UTC)
    assert acc.purge_expired_tombstones(now) >= 1
    with db.system() as c:
        assert c.execute(text("SELECT count(*) FROM identity_tombstones WHERE key_hash=:k"), {"k": old}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM identity_tombstones WHERE period=:p"),
                         {"p": now.date().replace(day=1)}).scalar() >= 2


def test_stale_tombstone_refreshed_on_new_deletion(acc, db):
    s, e = _sub(), _email("stale")
    k = identity_key_hash("github", s, "", SALT)
    with db.system() as c:
        c.execute(text("INSERT INTO identity_tombstones(key_hash, period) VALUES (:k, date '2000-01-01')"), {"k": k})
    a = acc.sign_in("github", s, e, True, "A")
    assert a.reset_blocked_until is None  # an old month's tombstone does not block
    acc.delete_account(a.id)
    with db.system() as c:
        assert c.execute(text("SELECT period FROM identity_tombstones WHERE key_hash=:k"), {"k": k}).scalar() \
            == dt.datetime.now(UTC).date().replace(day=1)


# ---- SECURITY DEFINER functions: cross-tenant safety

def test_lookup_functions_return_only_live_ids(acc, db):
    s, e = _sub(), _email()  # _email() is already lower-case, i.e. the exact form
    a = acc.sign_in("github", s, e, True, "A")
    with db.system() as c:
        assert str(c.execute(text("SELECT account_by_identity('github', :s)"), {"s": s}).scalar()) == a.id
        assert str(c.execute(text("SELECT account_by_email(:e)"), {"e": e}).scalar()) == a.id
        assert c.execute(text("SELECT account_by_identity('github', 'nope')")).scalar() is None
        assert c.execute(text("SELECT account_by_email('nobody@x.io')")).scalar() is None
    acc.delete_account(a.id)
    with db.system() as c:
        assert c.execute(text("SELECT account_by_email(:e)"), {"e": e}).scalar() is None
        assert c.execute(text("SELECT count(*) FROM accounts")).scalar() == 0  # RLS still hides tables


def test_accept_invitation_requires_matching_account_scope(acc, db):
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email()
    victim = acc.sign_in("github", _sub(), e, True, "V")
    tok = acc.invite(t, owner.id, e, "member")
    import hashlib
    h = hashlib.sha256(tok.encode()).hexdigest()
    attacker = acc.sign_in("github", _sub(), _email(), True, "X")
    with pytest.raises(DBAPIError):  # caller scoped as attacker cannot accept on the victim's behalf
        with db.account(attacker.id) as c:
            c.execute(text("SELECT accept_invitation(:v, :h)"), {"v": victim.id, "h": h})
    with pytest.raises(DBAPIError):  # nor with no scope at all
        with db.system() as c:
            c.execute(text("SELECT accept_invitation(:v, :h)"), {"v": victim.id, "h": h})
    assert acc.accept_invite(victim.id, tok) == t


def test_create_account_function_refuses_mismatched_scope(db):
    a, t = str(uuid.uuid4()), str(uuid.uuid4())
    with pytest.raises(DBAPIError):
        with db.account(str(uuid.uuid4())) as c:
            c.execute(text("SELECT create_account_with_personal_org(:a, :t, 'x@y.io', 'x@y.io', 'X', 'github', :s, :n)"),
                      {"a": a, "t": t, "s": _sub(), "n": f"p-{t}"})


def test_purge_function_cannot_delete_current_month(db):
    k = f"cur-{uuid.uuid4()}"
    today = dt.datetime.now(UTC).date().replace(day=1)
    with db.system() as c:
        c.execute(text("INSERT INTO identity_tombstones(key_hash, period) VALUES (:k, :p)"), {"k": k, "p": today})
        c.execute(text("SELECT purge_identity_tombstones(date '2999-01-01')"))
        assert c.execute(text("SELECT count(*) FROM identity_tombstones WHERE key_hash=:k"), {"k": k}).scalar() == 1


def test_accept_invitation_refused_for_frozen_org(acc, db):
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("frz")
    tok = acc.invite(t, owner.id, e, "admin")
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    acc.delete_account(owner.id)
    assert acc.is_frozen(t)
    with pytest.raises(InviteInvalid):
        acc.accept_invite(joiner.id, tok)
    assert _role(db, t, joiner.id) is None


def test_link_racing_delete_re_resolves(acc, db, monkeypatch):
    e = _email("race")
    victim = acc.sign_in("github", _sub(), e, True, "V")
    real_link, calls = AccountStore._link, []

    def link_after_delete(self, aid, provider, subject):  # the account is deleted between lookup and link
        if not calls:
            acc.delete_account(aid)
        calls.append(aid)
        return real_link(self, aid, provider, subject)

    monkeypatch.setattr(AccountStore, "_link", link_after_delete)
    s = _sub()
    fresh = acc.sign_in("google", s, e, True, "V")
    assert calls == [victim.id]  # link refused once, then a new account was created rather than resurrecting
    assert fresh.id != victim.id and fresh.reset_blocked_until is not None
    with db.account(victim.id) as c:
        assert c.execute(text("SELECT count(*) FROM identities")).scalar() == 0
    with db.account(fresh.id) as c:
        assert [r[0] for r in c.execute(text("SELECT subject FROM identities"))] == [s]
