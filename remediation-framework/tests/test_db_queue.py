import threading, uuid, pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from remediation.queue import Queue, backoff


@pytest.fixture()
def tenants(db):
    a, b = db.create_tenant("a-" + uuid.uuid4().hex[:6], 1), db.create_tenant("b-" + uuid.uuid4().hex[:6], 5)
    pa = db.add_project(a, "pa", "org/" + uuid.uuid4().hex[:6]); pb = db.add_project(b, "pb", "org/" + uuid.uuid4().hex[:6])
    return a, b, pa, pb


def test_app_role_is_not_privileged(db):
    with db.system() as c:
        r = c.execute(text("select rolsuper, rolbypassrls from pg_roles where rolname=current_user")).one()
    assert (r[0], r[1]) == (False, False)


def test_rls_tenant_isolation(db, tenants):
    a, b, pa, pb = tenants
    assert [p["name"] for p in db.projects(a)] == ["pa"]
    assert [p["name"] for p in db.projects(b)] == ["pb"]
    with db.tenant(a) as c:   # cross-tenant read by id returns nothing
        assert c.execute(text("select count(*) from projects where id=:i"), {"i": pb}).scalar() == 0
    with pytest.raises(DBAPIError):   # cross-tenant write blocked by WITH CHECK
        with db.tenant(a) as c:
            c.execute(text("insert into projects(tenant_id,name,repo) values (:t,'x','evil/x')"), {"t": b})
    with db.system() as c:    # no tenant context => sees nothing
        assert c.execute(text("select count(*) from projects")).scalar() == 0


def test_enqueue_idempotent(db, tenants):
    a, b, pa, pb = tenants; q = Queue(db)
    j1, c1 = q.enqueue(a, pa, "k1"); j2, c2 = q.enqueue(a, pa, "k1")
    assert (c1, c2, j1 == j2) == (True, False, True)
    j3, c3 = q.enqueue(b, pb, "k1")      # same key, other tenant: independent
    assert c3 and j3 != j1


def test_claim_cap_and_retry_and_dead_letter(db, tenants):
    a, b, pa, pb = tenants; q = Queue(db, backoff_base=0)
    j1, _ = q.enqueue(a, pa, "c1", max_attempts=2); j2, _ = q.enqueue(a, pa, "c2")
    got = []
    while True:
        n = q.claim("w1")
        if not n: break
        got.append(n)
    a_running = [g for g in got if str(g["tenant_id"]) == a]
    assert len(a_running) == 1, "tenant a has max_concurrency=1, so only one job may run"
    jid = str(a_running[0]["id"])
    assert q.fail(a, jid, "w1", "boom") == "retry"
    again = None
    for _ in range(10):
        again = q.claim("w2")
        if again and str(again["id"]) == jid: break
        if again: q.complete(str(again["tenant_id"]), str(again["id"]), "w2", "verified", {})   # other job: finish it
    assert again and again["attempts"] == 2
    assert q.fail(a, jid, "w2", "boom2") == "dead"
    assert q.get(a, jid)["status"] == "dead"


def test_lease_expiry_reaped_and_stale_worker_cannot_complete(db, tenants):
    a, b, pa, pb = tenants; q = Queue(db, backoff_base=0)
    j, _ = q.enqueue(b, pb, "lease")
    c = None
    for _ in range(20):
        c = q.claim("wX", lease_seconds=0)
        if c and str(c["id"]) == j: break
    assert c and str(c["id"]) == j
    import time; time.sleep(0.05)
    assert q.reap() >= 1
    assert q.get(b, j)["status"] == "queued"
    assert q.complete(b, j, "wX", "verified", {}) is False    # stale lease holder rejected


def test_audit_append_only_and_hash_chain(db, tenants):
    a = tenants[0]
    db.audit(a, "alice", "x"); db.audit(a, "bob", "y", "res", {"k": 1})
    assert db.audit_verify() == 0
    with pytest.raises(DBAPIError):
        with db.system() as c: c.execute(text("update audit_log set actor='mallory'"))
    with pytest.raises(DBAPIError):
        with db.system() as c: c.execute(text("delete from audit_log"))
    with pytest.raises(DBAPIError):    # app role cannot forge rows directly
        with db.system() as c: c.execute(text("insert into audit_log(actor,action,prev_hash,hash) values ('m','m','0','0')"))


def test_backoff_monotonic():
    assert [backoff(i) for i in (1, 2, 3)] == [5, 10, 20] and backoff(50) == 600


def test_cross_tenant_foreign_key_is_rejected(db, tenants):
    """Regression: plain FKs bypass RLS, so tenant B could attach a job to tenant A's project. Composite FKs forbid it."""
    a, b, pa, pb = tenants
    with pytest.raises(DBAPIError):
        Queue(db).enqueue(b, pa, "steal")
