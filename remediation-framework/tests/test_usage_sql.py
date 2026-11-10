"""Usage ledger (migration 0004): reserve/consume/release/grant/reap/status as rem_app under per-person RLS."""
import datetime as dt
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

NOW = dt.datetime(2026, 11, 15, 12, 0, tzinfo=dt.timezone.utc)
MIN = dt.timedelta(minutes=40)
HOLD = dt.timedelta(days=7)


class Person:
    """An account plus the salted email/identity keys the app would compute for it."""

    def __init__(self, db, email_key=None, identity_key=None):
        self.db, self.id = db, str(uuid.uuid4())
        self.email_key = email_key or f"ek-{uuid.uuid4()}"
        self.identity_key = identity_key or f"ik-{uuid.uuid4()}"
        with db.account(self.id) as c:
            c.execute(text("INSERT INTO accounts(id,email,email_norm) VALUES (:i,:e,:e)"),
                      {"i": self.id, "e": f"{self.id}@x.io"})

    def _k(self, **kw):
        return {"a": self.id, "ek": self.email_key, "ik": self.identity_key, "now": NOW, **kw}

    def reserve(self, job=None, now=NOW):
        job = job or str(uuid.uuid4())
        with self.db.account(self.id) as c:
            r = c.execute(text("SELECT usage_reserve(:a, :ek, :ik, :j, :now)"), self._k(j=job, now=now)).scalar()
        return r, job

    def consume(self, job, now=NOW):
        with self.db.account(self.id) as c:
            c.execute(text("SELECT usage_consume(:a, :j, :now)"), self._k(j=job, now=now))

    def release(self, job, reason="failed"):
        with self.db.account(self.id) as c:
            c.execute(text("SELECT usage_release(:a, :j, :r)"), self._k(j=job, r=reason))

    def mark_awaiting(self, job):
        with self.db.account(self.id) as c:
            c.execute(text("SELECT usage_mark_awaiting(:a, :j)"), self._k(j=job))

    def status(self, now=NOW):
        with self.db.account(self.id) as c:
            r = c.execute(text("SELECT * FROM usage_status(:a, :ek, :ik, :now)"), self._k(now=now)).mappings().one()
        return dict(r)

    def grant(self, qty, now=NOW):
        with self.db.system() as c:
            c.execute(text("SELECT set_config('app.admin', 'on', true)"))
            c.execute(text("SELECT usage_grant(:a, :ek, :ik, :q, :now, 'request granted')"), self._k(q=qty, now=now))

    def events(self):
        with self.db.account(self.id) as c:
            return [tuple(r) for r in c.execute(text("SELECT kind, job_id::text FROM usage_events ORDER BY id"))]


def _reap(db, now, keep=()):
    with db.system() as c:
        return c.execute(text("SELECT usage_reap(:now, :max, :hold, CAST(:keep AS uuid[]))"),
                         {"now": now, "max": MIN, "hold": HOLD, "keep": list(keep)}).scalar()


def test_hatchling_allows_three_then_quota_exhausted(db):
    p = Person(db)
    assert [p.reserve()[0] for _ in range(3)] == ["ok"] * 3
    assert p.reserve()[0] == "quota_exhausted"
    s = p.status()
    assert (s["allowance"], s["consumed"], s["reserved"], s["remaining"]) == (3, 0, 3, 0)
    assert s["resets_at"] == dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def test_release_frees_a_slot(db):
    p = Person(db)
    jobs = [p.reserve()[1] for _ in range(3)]
    p.release(jobs[0])
    p.release(jobs[0])  # idempotent
    assert p.reserve()[0] == "ok"
    assert p.reserve()[0] == "quota_exhausted"


def test_consume_twice_is_idempotent(db):
    p = Person(db)
    _, job = p.reserve()
    p.consume(job)
    p.consume(job)
    s = p.status()
    assert (s["consumed"], s["reserved"], s["remaining"]) == (1, 0, 2)
    assert [k for k, _ in p.events()] == ["reserve", "consume"]


def test_consume_after_release_and_release_after_consume_are_noops(db):
    p = Person(db)
    _, j1 = p.reserve()
    p.release(j1)
    p.consume(j1)
    _, j2 = p.reserve()
    p.consume(j2)
    p.release(j2)
    s = p.status()
    assert (s["consumed"], s["reserved"], s["remaining"]) == (1, 0, 2)
    assert [k for k, _ in p.events()] == ["reserve", "release", "reserve", "consume"]


def test_consume_reuses_the_reserve_period(db):
    p = Person(db)
    _, job = p.reserve(now=dt.datetime(2026, 11, 30, 23, 50, tzinfo=dt.timezone.utc))
    p.consume(job, now=dt.datetime(2026, 12, 1, 0, 5, tzinfo=dt.timezone.utc))
    assert p.status()["consumed"] == 1
    assert p.status(now=dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc))["consumed"] == 0


def test_consume_without_reservation_raises(db):
    p = Person(db)
    with pytest.raises(DBAPIError, match="no reservation"):
        p.consume(str(uuid.uuid4()))


def test_grant_raises_allowance_for_this_period_only(db):
    p = Person(db)
    for _ in range(3):
        p.consume(p.reserve()[1])
    assert p.reserve()[0] == "quota_exhausted"
    p.grant(2)
    assert p.status()["allowance"] == 5
    assert [p.reserve()[0] for _ in range(3)] == ["ok", "ok", "quota_exhausted"]
    dec = p.status(now=dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc))
    assert (dec["allowance"], dec["consumed"], dec["reserved"], dec["remaining"]) == (3, 0, 0, 3)


def test_grant_requires_admin(db):
    p = Person(db)
    with pytest.raises(DBAPIError, match="admin only"):
        with db.account(p.id) as c:
            c.execute(text("SELECT usage_grant(:a, :ek, :ik, 5, :now, 'self')"), p._k())


def test_reap_releases_stale_reservations_except_kept(db):
    p = Person(db)
    _, old = p.reserve(now=NOW - dt.timedelta(minutes=41))
    _, kept = p.reserve(now=NOW - dt.timedelta(minutes=41))
    _, fresh = p.reserve(now=NOW - dt.timedelta(minutes=5))
    assert _reap(db, NOW, keep=[kept]) >= 1
    ev = p.events()
    assert ("release", old) in ev
    assert ("release", kept) not in ev and ("release", fresh) not in ev
    assert p.status()["reserved"] == 2


def test_reap_holds_awaiting_approval_for_hold_age(db):
    p = Person(db)
    _, job = p.reserve(now=NOW - dt.timedelta(hours=2))
    p.mark_awaiting(job)
    _reap(db, NOW)
    assert ("release", job) not in p.events()
    _reap(db, NOW + dt.timedelta(days=8))
    assert ("release", job) in p.events()


def test_accounts_sharing_email_key_share_one_allowance(db):
    a = Person(db)  # bob@x.com
    b = Person(db, email_key=a.email_key)  # bob+x@x.com: same normalised email, different identity
    a.consume(a.reserve()[1])
    a.reserve()
    assert b.reserve()[0] == "ok"
    assert b.reserve()[0] == "quota_exhausted"
    assert a.status()["remaining"] == 0


def test_delete_and_resign_up_keeps_the_months_usage(db):
    a = Person(db)
    for _ in range(3):
        a.consume(a.reserve()[1])
    with db.account(a.id) as c:
        c.execute(text("UPDATE accounts SET email='', email_norm=:n, deleted_at=now() WHERE id=:a"),
                  {"n": f"deleted:{a.id}", "a": a.id})
    again = Person(db, email_key=a.email_key, identity_key=a.identity_key)
    assert again.status()["consumed"] == 3
    assert again.reserve()[0] == "quota_exhausted"
    renamed = Person(db, identity_key=a.identity_key)  # same GitHub identity, changed email
    assert renamed.reserve()[0] == "quota_exhausted"


def test_concurrent_reserves_never_exceed_allowance(db):
    from concurrent.futures import ThreadPoolExecutor
    a = Person(db)
    b = Person(db, identity_key=a.identity_key)  # a second account reaching the same person via the identity key
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda i: (a if i % 2 else b).reserve()[0], range(12)))
    assert results.count("ok") == 3 and results.count("quota_exhausted") == 9

def test_functions_refuse_another_persons_account(db):
    a, b = Person(db), Person(db)
    with db.account(a.id) as c:
        with pytest.raises(DBAPIError, match="account scope mismatch"):
            c.execute(text("SELECT usage_reserve(:b, :ek, :ik, :j, :now)"),
                      {"b": b.id, "ek": b.email_key, "ik": b.identity_key, "j": str(uuid.uuid4()), "now": NOW})
    _, job = b.reserve()
    for sql in ("SELECT usage_consume(:b, :j, :now)", "SELECT usage_release(:b, :j, 'x')",
                "SELECT usage_mark_awaiting(:b, :j)", "SELECT * FROM usage_status(:b, :ek, :ik, :now)"):
        with pytest.raises(DBAPIError, match="account scope mismatch"):
            with db.account(a.id) as c:
                c.execute(text(sql), {"b": b.id, "j": job, "ek": b.email_key, "ik": b.identity_key, "now": NOW})
    with pytest.raises(DBAPIError, match="account scope mismatch"):
        with db.system() as c:
            c.execute(text("SELECT usage_reserve(:b, :ek, :ik, :j, :now)"),
                      {"b": b.id, "ek": b.email_key, "ik": b.identity_key, "j": str(uuid.uuid4()), "now": NOW})


def test_person_cannot_see_another_persons_events(db):
    a, b = Person(db), Person(db)
    b.reserve()
    a.reserve()
    with db.account(a.id) as c:
        assert c.execute(text("SELECT count(*) FROM usage_events WHERE account_id=:b"), {"b": b.id}).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM usage_events")).scalar() == 1
    with db.system() as c:
        assert c.execute(text("SELECT count(*) FROM usage_events")).scalar() == 0


@pytest.mark.parametrize("sql", [
    "INSERT INTO usage_events(account_id,email_key,identity_key,kind,period,qty) "
    "VALUES (:a,'e','i','grant','2026-11-01',100)",
    "UPDATE usage_events SET qty = 0 WHERE account_id = :a",
    "DELETE FROM usage_events WHERE account_id = :a",
    "INSERT INTO account_plans(account_id, plan_code) VALUES (:a, 'king')",
    "INSERT INTO plans(code,name,included_uses,overage_mode) VALUES ('free4all','x',999,'metered')",
])
def test_direct_writes_denied(db, sql):
    p = Person(db)
    p.reserve()
    with pytest.raises(DBAPIError, match="permission denied"):
        with db.account(p.id) as c:
            c.execute(text(sql), {"a": p.id})


def test_plans_seeded_and_world_readable(db):
    with db.system() as c:
        rows = {r.code: r for r in c.execute(text("SELECT * FROM plans"))}
    assert set(rows) == {"hatchling", "weaver", "warden", "king"}
    h = rows["hatchling"]
    assert (h.included_uses, h.repo_limit, h.seat_limit, h.overage_mode) == (3, 3, 1, "blocked")
    for code in ("weaver", "warden", "king"):
        assert rows[code].price_note == "TBD" and rows[code].overage_mode == "metered"


def test_paid_plan_allowance_comes_from_plan_row(db, pg_urls):
    from sqlalchemy import create_engine
    p = Person(db)
    owner = create_engine(pg_urls[0])
    with owner.begin() as c:
        c.execute(text("INSERT INTO account_plans(account_id, plan_code) VALUES (:a, 'weaver')"), {"a": p.id})
        uses = c.execute(text("SELECT included_uses FROM plans WHERE code='weaver'")).scalar()
    owner.dispose()
    assert p.status()["allowance"] == uses
    with db.account(p.id) as c:
        assert c.execute(text("SELECT plan_code FROM account_plans")).scalar() == "weaver"


def test_usage_requests_person_can_file_and_see_only_own(db):
    a, b = Person(db), Person(db)
    with db.account(a.id) as c:
        c.execute(text("INSERT INTO usage_requests(account_id, message) VALUES (:a, 'more please')"), {"a": a.id})
        with pytest.raises(DBAPIError):
            with c.begin_nested():
                c.execute(text("INSERT INTO usage_requests(account_id, message, status, granted_qty) "
                               "VALUES (:a, 'x', 'granted', 50)"), {"a": a.id})
    with db.account(b.id) as c:
        assert c.execute(text("SELECT count(*) FROM usage_requests")).scalar() == 0
        with pytest.raises(DBAPIError, match="row-level security"):
            with c.begin_nested():
                c.execute(text("INSERT INTO usage_requests(account_id, message) VALUES (:a, 'spoof')"), {"a": a.id})
    with db.account(a.id) as c:
        assert c.execute(text("SELECT status FROM usage_requests")).scalar() == "pending"
        with pytest.raises(DBAPIError, match="permission denied"):
            with c.begin_nested():
                c.execute(text("UPDATE usage_requests SET status='granted', granted_qty=50"))


def test_migration_down_up_removes_metering(pg_urls, db):
    from alembic import command
    from alembic.config import Config
    from remediation.db import MIGRATIONS
    cfg = Config(str(MIGRATIONS.parent / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", pg_urls[0].replace("%", "%%"))
    q = "SELECT count(*) FROM pg_proc WHERE proname LIKE 'usage\\_%'"
    command.downgrade(cfg, "0003")
    try:
        with db.system() as c:
            assert c.execute(text("SELECT to_regclass('public.usage_events')")).scalar() is None
            assert c.execute(text(q)).scalar() == 0
            assert c.execute(text("SELECT to_regclass('public.accounts')")).scalar() is not None
    finally:
        command.upgrade(cfg, "head")
    with db.system() as c:
        assert c.execute(text(q)).scalar() == 11
    assert Person(db).reserve()[0] == "ok"
