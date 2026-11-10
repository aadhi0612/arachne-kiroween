import re
import uuid
from pathlib import Path
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from billing_contract import run_contract
from remediation.billing import (BadSignature, ConfigError, NullProvider, PaymentsNotEnabled, build_provider)
from remediation.billing.placeholder import PlaceholderProvider
from remediation.secrets import SecretNotFound

SECRET = b"unit-test-secret"
SRC = Path(__file__).resolve().parents[1] / "src/remediation"
MIG = Path(__file__).resolve().parents[1] / "migrations"


class _Secrets:
    def get(self, name):
        if name != "billing_webhook_secret": raise SecretNotFound(name)
        return "s3cret"


def test_contract_in_memory():
    run_contract(lambda: PlaceholderProvider(SECRET))


def test_contract_db_backed_usage_idempotent(db, pg_urls):
    run_contract(lambda: PlaceholderProvider(SECRET, db=db))
    p, k = PlaceholderProvider(SECRET, db=db), f"k-{uuid.uuid4()}"
    a = _mk(db)
    p.report_usage(a, 2, k); p.report_usage(a, 2, k)
    from sqlalchemy import create_engine
    with create_engine(pg_urls[0]).connect() as c:      # owner: rem_app has no read grant on this table
        assert c.execute(text("SELECT count(*) FROM billing_usage_reports WHERE idempotency_key=:k"), {"k": k}).scalar() == 1


def test_wrong_secret_rejected():
    h, b = PlaceholderProvider(b"other").simulate("payment.failed", str(uuid.uuid4()))
    with pytest.raises(BadSignature):
        PlaceholderProvider(SECRET).parse_webhook(h, b)


def test_null_provider_refuses():
    n = NullProvider()
    for call in (lambda: n.create_customer("a", "e"), lambda: n.start_checkout("a", "weaver", "u", "u"),
                 lambda: n.portal_url("a", "u"), lambda: n.report_usage("a", 1, "k"), lambda: n.cancel("a")):
        with pytest.raises(PaymentsNotEnabled):
            call()
    with pytest.raises(BadSignature):
        n.parse_webhook({}, b"{}")


def test_build_provider_selection():
    assert isinstance(build_provider({}, _Secrets()), NullProvider)
    assert isinstance(build_provider({"BILLING_PROVIDER": "none"}, _Secrets()), NullProvider)
    p = build_provider({"BILLING_PROVIDER": "placeholder", "PROFILE": "dev"}, _Secrets())
    assert isinstance(p, PlaceholderProvider)
    with pytest.raises(ConfigError):
        build_provider({"BILLING_PROVIDER": "placeholder", "PROFILE": "prod"}, _Secrets())
    with pytest.raises(ConfigError):   # unset PROFILE means prod
        build_provider({"BILLING_PROVIDER": "placeholder"}, _Secrets())
    with pytest.raises(ConfigError):
        build_provider({"BILLING_PROVIDER": "bogus", "PROFILE": "dev"}, _Secrets())


def test_no_processor_named_outside_placeholder():
    pat = re.compile("stripe|razorpay|paddle|lemon", re.I)
    for f in (SRC / "billing").glob("*.py"):
        if f.name != "placeholder.py":
            assert not pat.search(f.read_text()), f
    for f in (MIG / "versions").glob("*.py"):
        assert not pat.search(f.read_text()), f


# ---- schema ----
def _mk(db):
    aid = str(uuid.uuid4())
    with db.account(aid) as c:
        c.execute(text("INSERT INTO accounts(id,email,email_norm,display_name) VALUES (:i,:e,:e,'x')"), {"i": aid, "e": f"{aid}@x.io"})
    return aid


def _apply(db, a, ts, status="active", plan="weaver"):
    with db.system() as c:
        return c.execute(text("SELECT billing_apply_subscription(:a,:p,:s,now(),'sub_1',:t,NULL)"),
                         {"a": a, "p": plan, "s": status, "t": ts}).scalar()


def test_subscription_rls_and_ordering(db):
    a, b = _mk(db), _mk(db)
    assert _apply(db, a, "2026-01-02T00:00:00Z") is True
    assert _apply(db, b, "2026-01-02T00:00:00Z") is True
    assert _apply(db, a, "2026-01-01T00:00:00Z", "canceled") is False      # older event ignored
    assert _apply(db, a, "2026-01-02T00:00:00Z", "canceled") is False      # replay ignored
    assert _apply(db, a, "2026-01-03T00:00:00Z", "past_due") is True
    with db.account(a) as c:
        rows = c.execute(text("SELECT account_id::text, status FROM subscriptions")).all()
        assert rows == [(a, "past_due")]
    with db.system() as c:
        assert c.execute(text("SELECT count(*) FROM subscriptions")).scalar() == 0   # no scope: nothing visible
    with pytest.raises(DBAPIError):
        _apply(db, a, "2026-01-04T00:00:00Z", "paused")                    # status CHECK
    with pytest.raises(DBAPIError):
        _apply(db, a, "2026-01-04T00:00:00Z", plan="nope")                 # plans FK


def test_customer_and_invoice_rls(db):
    a, b = _mk(db), _mk(db)
    with db.system() as c:
        c.execute(text("SELECT billing_upsert_customer(:a,'placeholder','c1')"), {"a": a})
        c.execute(text("SELECT billing_upsert_customer(:a,'placeholder','c2')"), {"a": a})
        c.execute(text("SELECT billing_record_invoice(:a,:i,1500,'USD','paid','https://x/i')"), {"a": a, "i": f"in_{a}"})
        c.execute(text("SELECT billing_record_invoice(:a,:i,1600,'USD','paid','https://x/i')"), {"a": a, "i": f"in_{a}"})
    with db.account(a) as c:
        assert c.execute(text("SELECT provider_customer_id FROM billing_customers")).scalar() == "c2"
        assert c.execute(text("SELECT amount_minor FROM invoices")).all() == [(1600,)]
    with db.account(b) as c:
        assert c.execute(text("SELECT count(*) FROM billing_customers")).scalar() == 0
        assert c.execute(text("SELECT count(*) FROM invoices")).scalar() == 0


def test_event_inbox_idempotent_and_closed(db):
    eid = f"evt_{uuid.uuid4()}"
    with db.system() as c:
        assert c.execute(text("SELECT billing_record_event('placeholder',:e,CAST(:p AS jsonb))"), {"e": eid, "p": '{"a": 1}'}).scalar() is True
        assert c.execute(text("SELECT billing_record_event('placeholder',:e,CAST(:p AS jsonb))"), {"e": eid, "p": '{"a": 2}'}).scalar() is False
        c.execute(text("SELECT billing_mark_event_processed('placeholder',:e)"), {"e": eid})
    for sql in ("SELECT count(*) FROM billing_events",
                "INSERT INTO billing_events(provider,event_id,payload) VALUES ('p','e','{}')"):
        with pytest.raises(DBAPIError, match="permission denied"):
            with db.system() as c:
                c.execute(text(sql))


def test_definers_refuse_person_scope_and_rem_app_cannot_write(db):
    a = _mk(db)
    calls = ["billing_upsert_customer(:a,'p','c')", "billing_record_event('p','e1','{}')", "billing_mark_event_processed('p','e1')",
             "billing_record_invoice(:a,'i1',1,'USD','paid',NULL)", "billing_usage_report('k1',:a,1)",
             "billing_apply_subscription(:a,'weaver','active',now(),'s',now(),NULL)"]
    for call in calls:
        with pytest.raises(DBAPIError, match="system scope required"):
            with db.account(a) as c:
                c.execute(text(f"SELECT {call}"), {"a": a})
    for sql in ("INSERT INTO billing_customers(account_id,provider,provider_customer_id) VALUES (:a,'p','c')",
                "INSERT INTO subscriptions(account_id,plan_code,status,provider_event_ts) VALUES (:a,'king','active',now())",
                "INSERT INTO invoices(account_id,provider_invoice_id,amount_minor,currency,status) VALUES (:a,'i',1,'USD','paid')",
                "INSERT INTO billing_usage_reports(idempotency_key,account_id,qty) VALUES ('k',:a,1)"):
        with pytest.raises(DBAPIError, match="permission denied"):
            with db.account(a) as c:
                c.execute(text(sql), {"a": a})


def test_migration_0007_down_up(pg_urls, db):
    from alembic import command
    from alembic.config import Config
    from remediation.db import MIGRATIONS
    cfg = Config(str(MIGRATIONS.parent / "alembic.ini"))
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", pg_urls[0].replace("%", "%%"))
    q = "SELECT count(*) FROM pg_proc WHERE proname LIKE 'billing\\_%'"
    command.downgrade(cfg, "0006")
    try:
        with db.system() as c:
            assert c.execute(text("SELECT to_regclass('public.subscriptions')")).scalar() is None
            assert c.execute(text(q)).scalar() == 0
            assert c.execute(text("SELECT to_regclass('public.usage_events')")).scalar() is not None
    finally:
        command.upgrade(cfg, "head")
    with db.system() as c:
        assert c.execute(text(q)).scalar() == 6
        assert c.execute(text("SELECT to_regclass('public.billing_events')")).scalar() is not None
