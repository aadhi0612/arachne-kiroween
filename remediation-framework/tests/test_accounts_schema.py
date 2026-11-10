import uuid
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError


def _mk_account(db, email):
    aid = str(uuid.uuid4())
    with db.account(aid) as c:
        c.execute(text("INSERT INTO accounts(id,email,email_norm,display_name) VALUES (:i,:e,:n,:d)"),
                  {"i": aid, "e": email, "n": email.lower(), "d": email})
        c.execute(text("INSERT INTO identities(provider,subject,account_id) VALUES ('github',:s,:i)"), {"s": f"s-{aid}", "i": aid})
    return aid


def _join(db, t, a, role="member"):
    with db.tenant(t) as c:
        c.execute(text("INSERT INTO memberships(tenant_id,account_id,role) VALUES (:t,:a,:r)"), {"t": t, "a": a, "r": role})


def test_account_rls_isolates_people(db):
    a, b = _mk_account(db, f"a-{uuid.uuid4()}@x.io"), _mk_account(db, f"b-{uuid.uuid4()}@x.io")
    with db.account(a) as c:
        assert [str(r[0]) for r in c.execute(text("SELECT id FROM accounts"))] == [a]
        assert c.execute(text("SELECT count(*) FROM accounts WHERE id=:b"), {"b": b}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM identities WHERE account_id=:b"), {"b": b}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM identities")).scalar() == 1
    with db.system() as c:  # no scope: nothing visible
        assert c.execute(text("SELECT count(*) FROM accounts")).scalar() == 0


def test_membership_visible_under_tenant_or_account_scope(db):
    a, b = _mk_account(db, f"a-{uuid.uuid4()}@x.io"), _mk_account(db, f"b-{uuid.uuid4()}@x.io")
    t = db.create_tenant(f"t-{uuid.uuid4()}")
    _join(db, t, a)
    with db.account(a) as c:
        assert c.execute(text("SELECT count(*) FROM memberships")).scalar() == 1
    with db.account(b) as c:
        assert c.execute(text("SELECT count(*) FROM memberships")).scalar() == 0
    with db.tenant(t) as c:
        assert c.execute(text("SELECT count(*) FROM memberships")).scalar() == 1


def test_membership_role_check(db):
    a = _mk_account(db, f"a-{uuid.uuid4()}@x.io")
    t = db.create_tenant(f"t-{uuid.uuid4()}")
    with pytest.raises(DBAPIError):
        with db.tenant(t) as c:
            c.execute(text("INSERT INTO memberships(tenant_id,account_id,role) VALUES (:t,:a,'root')"), {"t": t, "a": a})


def test_person_cannot_self_insert_membership_via_account_scope(db):
    a = _mk_account(db, f"a-{uuid.uuid4()}@x.io")
    t = db.create_tenant(f"t-{uuid.uuid4()}")
    with pytest.raises(DBAPIError, match="row-level security"):
        with db.account(a) as c:
            c.execute(text("INSERT INTO memberships(tenant_id,account_id,role) VALUES (:t,:a,'owner')"), {"t": t, "a": a})


def test_member_cannot_promote_self_via_account_scope(db):
    a = _mk_account(db, f"a-{uuid.uuid4()}@x.io")
    t = db.create_tenant(f"t-{uuid.uuid4()}")
    _join(db, t, a)
    try:
        with db.account(a) as c:
            n = c.execute(text("UPDATE memberships SET role='owner' WHERE account_id=:a"), {"a": a}).rowcount
    except DBAPIError:
        n = 0
    assert n == 0
    with db.tenant(t) as c:
        assert c.execute(text("SELECT role FROM memberships WHERE account_id=:a"), {"a": a}).scalar() == "member"
    with db.account(a) as c:  # but a person can leave
        assert c.execute(text("DELETE FROM memberships WHERE account_id=:a"), {"a": a}).rowcount == 1


def test_sessions_only_visible_to_owner(db):
    a, b = _mk_account(db, f"a-{uuid.uuid4()}@x.io"), _mk_account(db, f"b-{uuid.uuid4()}@x.io")
    with db.account(a) as c:
        c.execute(text("INSERT INTO sessions(id_hash,account_id,csrf_token,expires_at) VALUES (:h,:a,'c',now()+interval '1 day')"),
                  {"h": f"h-{a}", "a": a})
    with db.account(b) as c:
        assert c.execute(text("SELECT count(*) FROM sessions")).scalar() == 0
    with db.account(a) as c:
        assert c.execute(text("SELECT count(*) FROM sessions")).scalar() == 1


def test_migration_down_up(pg_urls, db):
    from alembic import command
    from alembic.config import Config
    from remediation.db import MIGRATIONS
    cfg = Config(str(MIGRATIONS.parent / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", pg_urls[0].replace("%", "%%"))
    command.downgrade(cfg, "0002")
    try:
        with db.system() as c:
            assert c.execute(text("SELECT to_regclass('public.accounts')")).scalar() is None
    finally:
        command.upgrade(cfg, "head")
    with db.system() as c:
        assert c.execute(text("SELECT to_regclass('public.accounts')")).scalar() is not None
