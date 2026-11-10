import re
import uuid
from pathlib import Path
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from billing_contract import ContractHooks, run_contract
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
    run_contract(lambda: PlaceholderProvider(SECRET),
                 ContractHooks(usage_count=lambda p, k: int(k in p._reported)))


class _BodyOnlyMac(PlaceholderProvider):
    """Broken: the MAC does not cover the timestamp."""
    def _sign(self, ts, body):
        return super()._sign("", body)


class _AcceptsAnySignature(PlaceholderProvider):
    """Broken: signature is never checked."""
    def parse_webhook(self, headers, body):
        h = {k.lower(): v for k, v in headers.items()}
        if "x-placeholder-timestamp" in h: h["x-placeholder-signature"] = self._sign(h["x-placeholder-timestamp"], body)
        return super().parse_webhook(h, body)


class _RaisesOnNonAscii(PlaceholderProvider):
    """Broken: leaks TypeError on a non-ASCII signature."""
    def parse_webhook(self, headers, body):
        import hmac
        hmac.compare_digest(headers.get("x-placeholder-signature", ""), "x")
        return super().parse_webhook(headers, body)


class _NoTimestampCap(PlaceholderProvider):
    """Broken: converts an unbounded timestamp, leaking OverflowError."""
    def parse_webhook(self, headers, body):
        h = {k.lower(): v for k, v in headers.items()}
        abs(1000.0 * 1000 - int(h.get("x-placeholder-timestamp", "0")))     # int too large for float: OverflowError
        return super().parse_webhook(headers, body)


class _CountsEveryReport(PlaceholderProvider):
    def report_usage(self, account_id, qty, idempotency_key):
        self._n = getattr(self, "_n", {}); self._n[idempotency_key] = self._n.get(idempotency_key, 0) + 1


@pytest.mark.parametrize("broken", [_BodyOnlyMac, _AcceptsAnySignature, _RaisesOnNonAscii, _NoTimestampCap])
def test_contract_fails_for_broken_providers(broken):
    with pytest.raises(AssertionError):
        run_contract(lambda: broken(SECRET))


def test_contract_fails_for_non_idempotent_usage():
    with pytest.raises(AssertionError, match="idempotent"):
        run_contract(lambda: _CountsEveryReport(SECRET), ContractHooks(usage_count=lambda p, k: p._n.get(k, 0)))


def test_validly_signed_but_malformed_payloads_raise_only_bad_signature():
    import json
    from datetime import datetime
    p = PlaceholderProvider(SECRET)
    good = {"id": "e1", "type": "payment.failed", "account_id": "a", "plan_code": None, "status": "past_due", "period_end": None}
    bodies = [b"not json", b"\xff\xfe", b"[]", b"null", json.dumps({**good, "id": 5}).encode(),
              json.dumps({**good, "type": "nope"}).encode(), json.dumps({k: v for k, v in good.items() if k != "id"}).encode(),
              json.dumps({**good, "period_end": "2026-01-01T00:00:00"}).encode(),     # naive
              json.dumps({**good, "period_end": "garbage"}).encode(), json.dumps({**good, "plan_code": 3}).encode()]
    now = datetime.now()
    for b in bodies:
        ts = str(int(now.timestamp() * 1000))
        with pytest.raises(BadSignature):
            p.parse_webhook({"X-Placeholder-Timestamp": ts, "X-Placeholder-Signature": p._sign(ts, b)}, b)


def test_contract_db_backed_usage_idempotent(db, pg_urls):
    from sqlalchemy import create_engine
    owner = create_engine(pg_urls[0])      # rem_app has no read grant on the reports table

    def count(p, k):
        with owner.connect() as c:
            return c.execute(text("SELECT count(*) FROM billing_usage_reports WHERE idempotency_key=:k"), {"k": k}).scalar()
    try:
        # the table has an FK-free account_id, but the contract's random account id is fine
        run_contract(lambda: PlaceholderProvider(SECRET, db=db), ContractHooks(usage_count=count))
    finally:
        owner.dispose()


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
    dev = {"BILLING_PROVIDER": "placeholder", "PROFILE": "dev"}

    class Blank:
        def __init__(self, v): self.v = v
        def get(self, name): return self.v
    with pytest.raises(ConfigError):
        build_provider(dev, None)
    for v in ("", "   \n"):
        with pytest.raises(ConfigError):
            build_provider(dev, Blank(v))
    with pytest.raises(ConfigError):
        build_provider({**dev, "BILLING_WEBHOOK_SECRET_NAME": "missing"}, _Secrets())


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


def _apply(db, a, ts, status="active", plan="weaver", eid="e0"):
    with db.system() as c:
        return c.execute(text("SELECT billing_apply_subscription(:a,:p,:s,now(),'sub_1',:t,:e,NULL)"),
                         {"a": a, "p": plan, "s": status, "t": ts, "e": eid}).scalar()


def test_same_instant_events_order_by_event_id(db):
    a = _mk(db)
    t = "2026-01-02T00:00:00.123Z"
    assert _apply(db, a, t, "active", eid="e1") is True
    assert _apply(db, a, t, "past_due", eid="e2") is True       # same instant, later id: applies
    assert _apply(db, a, t, "active", eid="e1") is False        # replay of the older: ignored
    assert _apply(db, a, t, "past_due", eid="e2") is False      # exact replay: ignored
    with db.account(a) as c:
        assert c.execute(text("SELECT status FROM subscriptions")).scalar() == "past_due"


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
        # recorded but not processed (e.g. a crash before processing): a provider retry must be handed the event again
        assert c.execute(text("SELECT billing_record_event('placeholder',:e,CAST(:p AS jsonb))"), {"e": eid, "p": '{"a": 2}'}).scalar() is True
        c.execute(text("SELECT billing_mark_event_processed('placeholder',:e)"), {"e": eid})
        assert c.execute(text("SELECT billing_record_event('placeholder',:e,CAST(:p AS jsonb))"), {"e": eid, "p": '{"a": 3}'}).scalar() is False
    for sql in ("SELECT count(*) FROM billing_events",
                "INSERT INTO billing_events(provider,event_id,payload) VALUES ('p','e','{}')"):
        with pytest.raises(DBAPIError, match="permission denied"):
            with db.system() as c:
                c.execute(text(sql))


def test_definers_refuse_person_scope_and_rem_app_cannot_write(db):
    a = _mk(db)
    calls = ["billing_upsert_customer(:a,'p','c')", "billing_record_event('p','e1','{}')", "billing_mark_event_processed('p','e1')",
             "billing_record_invoice(:a,'i1',1,'USD','paid',NULL)", "billing_usage_report('k1',:a,1)",
             "billing_apply_subscription(:a,'weaver','active',now(),'s',now(),'e',NULL)"]
    for call in calls:
        with pytest.raises(DBAPIError, match="system scope required"):
            with db.account(a) as c:
                c.execute(text(f"SELECT {call}"), {"a": a})
    for sql in ("INSERT INTO billing_customers(account_id,provider,provider_customer_id) VALUES (:a,'p','c')",
                "INSERT INTO subscriptions(account_id,plan_code,status,provider_event_ts,last_event_id) VALUES (:a,'king','active',now(),'e')",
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
        assert c.execute(text(q)).scalar() == 9      # six from 0007 plus three plan-sync functions from 0008
        assert c.execute(text("SELECT to_regclass('public.billing_events')")).scalar() is not None
