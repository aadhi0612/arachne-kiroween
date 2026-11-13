"""Billing service + webhook endpoint against real Postgres, with the placeholder provider as the fake gateway."""
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from remediation.api.app import create_app
from remediation.api.auth_routes import RateLimiter
from remediation.api.billing_routes import MAX_WEBHOOK_BYTES, billing_router
from remediation.billing import BadSignature, BillingEvent, NullProvider
from remediation.billing.placeholder import PlaceholderProvider
from remediation.billing.service import BillingService, CheckoutUrls
from remediation.store.factory import open_store
from remediation.store.scopes import SystemScope

SECRET = b"svc-test-secret"
T0 = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)
UTC = timezone.utc


class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t
    def advance(self, **kw): self.t += timedelta(**kw)


@pytest.fixture()
def clock():
    return Clock(T0)


@pytest.fixture()
def prov(clock):
    return PlaceholderProvider(SECRET, clock=lambda: clock.t.timestamp())      # the gateway signs "now", always


@pytest.fixture()
def ports(db):
    return open_store("postgres", db=db, salt=SALT)


@pytest.fixture()
def svc(ports, prov, clock):
    return BillingService(ports, prov, clock=clock)


def mk(db):
    aid = str(uuid.uuid4())
    with db.account(aid) as c:
        c.execute(text("INSERT INTO accounts(id,email,email_norm,display_name) VALUES (:i,:e,:e,'x')"), {"i": aid, "e": f"{aid}@x.io"})
    return aid


def plan_of(db, aid):
    with db.account(aid) as c:
        return c.execute(text("SELECT plan_code FROM account_plans")).scalar()


def sub_of(db, aid):
    with db.account(aid) as c:
        r = c.execute(text("SELECT plan_code, status FROM subscriptions")).first()
    return tuple(r) if r else None


def send(svc, prov, kind, aid, plan="weaver", at=None, eid=None):
    """Deliver an event created at `at` (default: now). It is signed at the current clock, as a real retry would be."""
    h, b = prov.simulate(kind, aid, plan, now=svc.clock(), event_id=eid, occurred_at=at)
    svc.apply_event(prov.parse_webhook(h, b))


@pytest.fixture()
def owner(pg_urls):
    from sqlalchemy import create_engine
    e = create_engine(pg_urls[0])      # rem_app has no read grant on the webhook inbox
    def q(sql):
        with e.begin() as c:
            r = c.execute(text(sql))
            return r.scalar() if r.returns_rows else None
    yield q
    e.dispose()


def audits(db, aid, action):
    with db.system() as c:
        return c.execute(text("SELECT count(*) FROM audit_log WHERE action = :a AND resource = :r"), {"a": action, "r": aid}).scalar()


def test_active_sets_plan_and_is_audited(db, svc, prov):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "warden", at=T0)
    assert plan_of(db, a) == "warden" and sub_of(db, a) == ("warden", "active")
    assert audits(db, a, "billing.subscription_changed") == 1


def test_duplicate_event_applied_once(db, svc, prov, owner):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0, event_id="evt_dup1")
    for _ in range(3): svc.apply_event(prov.parse_webhook(h, b))
    assert audits(db, a, "billing.subscription_changed") == 1
    assert owner("SELECT count(*) FROM billing_events WHERE event_id='evt_dup1'") == 1


def test_out_of_order_canceled_before_older_active_stays_canceled(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "subscription.canceled", a, "weaver", at=T0 + timedelta(minutes=2), eid="e_cancel")
    send(svc, prov, "checkout.completed", a, "weaver", at=T0, eid="e_active")        # older, delivered late
    assert sub_of(db, a) == ("weaver", "canceled")
    assert plan_of(db, a) in (None, "hatchling")
    assert audits(db, a, "billing.event_ignored") == 1
    clock.advance(days=40)
    svc.sweep()
    assert plan_of(db, a) in (None, "hatchling")


def test_same_instant_orders_by_event_id(db, svc, prov):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, at=T0, eid="e2")
    send(svc, prov, "subscription.canceled", a, at=T0, eid="e1")      # same instant, lower id: stale
    assert sub_of(db, a) == ("weaver", "active") and plan_of(db, a) == "weaver"


def test_past_due_keeps_plan_for_grace_then_reverts(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, at=T0)
    clock.advance(days=1)
    send(svc, prov, "payment.failed", a, at=clock.t)
    assert sub_of(db, a) == ("weaver", "past_due") and plan_of(db, a) == "weaver"
    clock.advance(days=6, hours=23)
    assert svc.sweep() == 0 and plan_of(db, a) == "weaver"
    clock.advance(hours=2)                       # 7 days + 1h after the failure
    assert svc.sweep() >= 1 and plan_of(db, a) == "hatchling"
    assert audits(db, a, "billing.plan_expired") == 1


def test_repeated_payment_failure_does_not_extend_grace(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, at=T0)
    send(svc, prov, "payment.failed", a, at=T0 + timedelta(days=1))
    clock.t = T0 + timedelta(days=5)
    send(svc, prov, "payment.failed", a, at=clock.t)
    clock.t = T0 + timedelta(days=8, hours=1)
    svc.sweep()
    assert plan_of(db, a) == "hatchling"


def test_past_due_event_after_grace_applies_hatchling_at_once(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, at=T0)
    clock.t = T0 + timedelta(days=10)
    send(svc, prov, "payment.failed", a, at=T0 + timedelta(days=1))     # delivered very late
    assert plan_of(db, a) == "hatchling"


def test_canceled_keeps_plan_until_period_end(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "king", at=T0)               # period_end = T0 + 30d
    clock.advance(days=2)
    send(svc, prov, "subscription.canceled", a, "king", at=clock.t)
    assert sub_of(db, a) == ("king", "canceled") and plan_of(db, a) == "king"
    clock.t = T0 + timedelta(days=29)
    assert svc.sweep() == 0 and plan_of(db, a) == "king"
    clock.t = T0 + timedelta(days=30, minutes=1)
    assert svc.sweep() == 1 and plan_of(db, a) == "hatchling"


def test_reactivation_after_cancel(db, svc, prov, clock):
    a = mk(db)
    send(svc, prov, "subscription.canceled", a, "weaver", at=T0)
    clock.advance(minutes=5)
    send(svc, prov, "checkout.completed", a, "warden", at=clock.t)
    assert plan_of(db, a) == "warden"
    clock.advance(days=60)
    assert svc.sweep() == 0 and plan_of(db, a) == "warden"


def test_crash_between_record_and_process_is_retried(db, svc, prov, monkeypatch, owner):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0, event_id="evt_crash")
    ev = prov.parse_webhook(h, b)
    real = svc._process
    monkeypatch.setattr(svc, "_process", lambda e: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError): svc.apply_event(ev)
    assert plan_of(db, a) is None
    assert owner("SELECT processed_at FROM billing_events WHERE event_id='evt_crash'") is None
    monkeypatch.setattr(svc, "_process", real)
    svc.apply_event(prov.parse_webhook(h, b))             # the provider retries
    assert plan_of(db, a) == "weaver"
    assert owner("SELECT processed_at FROM billing_events WHERE event_id='evt_crash'") is not None


def test_unknown_account_or_plan_is_ignored_and_marked_processed(db, svc, prov, owner):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "no-such-plan", at=T0, eid="evt_badplan")
    send(svc, prov, "checkout.completed", str(uuid.uuid4()), "weaver", at=T0, eid="evt_noacct")
    send(svc, prov, "checkout.completed", "not-a-uuid", "weaver", at=T0, eid="evt_badid")
    assert plan_of(db, a) is None
    assert owner("SELECT count(*) FROM billing_events WHERE event_id IN ('evt_badplan','evt_noacct','evt_badid') "
                 "AND processed_at IS NOT NULL") == 3


def test_account_plans_not_writable_by_the_app_role(db):
    a = mk(db)
    from sqlalchemy.exc import DBAPIError
    with pytest.raises(DBAPIError):
        with db.account(a) as c:
            c.execute(text("SELECT billing_set_plan(CAST(:a AS uuid), 'king')"), {"a": a})     # person scope is refused


def test_checkout_customer_and_portal(db, svc):
    a = mk(db)
    s = svc.checkout(a, "weaver", CheckoutUrls("https://app/ok", "https://app/no"))
    assert s.url.startswith("https://")
    assert svc.portal(a, "https://app/").startswith("https://")
    with db.account(a) as c:
        assert c.execute(text("SELECT count(*) FROM billing_customers")).scalar() == 1
    from remediation.billing.service import UnknownPlan
    for bad in ("hatchling", "nope"):
        with pytest.raises(UnknownPlan): svc.checkout(a, bad, CheckoutUrls("https://app/ok", "https://app/no"))


def test_retry_signed_later_keeps_its_original_event_time_and_stays_stale(db, svc, prov, clock, monkeypatch, owner):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=clock.t, event_id="evt_A", occurred_at=T0)
    real = svc._process
    monkeypatch.setattr(svc, "_process", lambda e: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError): svc.apply_event(prov.parse_webhook(h, b))      # A recorded, not processed
    monkeypatch.setattr(svc, "_process", real)
    send(svc, prov, "subscription.canceled", a, "weaver", at=T0 + timedelta(minutes=1))
    assert sub_of(db, a) == ("weaver", "canceled")
    clock.advance(minutes=3)
    h2, b2 = prov.simulate("checkout.completed", a, "weaver", now=clock.t, event_id="evt_A", occurred_at=T0)   # the retry
    assert prov.parse_webhook(h2, b2).occurred_at == T0
    svc.apply_event(prov.parse_webhook(h2, b2))
    assert sub_of(db, a) == ("weaver", "canceled")
    assert owner(f"SELECT count(*) FROM audit_log WHERE action='billing.event_ignored' AND resource='{a}' "
                 "AND detail->>'reason'='stale'") == 1


def test_event_without_a_provider_time_is_ignored_not_ordered_by_arrival(db, svc, owner):
    a = mk(db)
    svc.apply_event(BillingEvent(id="evt_notime", type="checkout.completed", account_id=a, plan_code="weaver",
                                 status="active", occurred_at=None))
    assert sub_of(db, a) is None and plan_of(db, a) is None
    assert owner("SELECT processed_at IS NOT NULL FROM billing_events WHERE event_id='evt_notime'") is True


def test_signed_body_without_event_time_is_bad_signature(prov, clock):
    import hashlib, hmac
    body = json.dumps({"id": "e", "type": "checkout.completed", "account_id": "x", "plan_code": "weaver",
                       "status": "active", "period_end": None}).encode()
    ts = str(int(clock.t.timestamp() * 1000))
    sig = hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    with pytest.raises(BadSignature):
        prov.parse_webhook({"x-placeholder-timestamp": ts, "x-placeholder-signature": sig}, body)


def test_concurrent_duplicate_is_audited_as_duplicate(db, svc, prov, owner):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0, event_id="evt_twice")
    ev = prov.parse_webhook(h, b)
    svc.apply_event(ev)
    svc._process(ev)          # a second delivery that raced past the inbox check
    assert owner(f"SELECT count(*) FROM audit_log WHERE action='billing.event_ignored' AND resource='{a}' "
                 "AND detail->>'reason'='duplicate'") == 1


def test_sweep_waits_for_a_concurrent_reactivation_and_does_not_downgrade(db, svc, prov, clock):
    import threading, time
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    send(svc, prov, "subscription.canceled", a, "weaver", at=T0 + timedelta(minutes=1))
    clock.t = T0 + timedelta(days=31)             # canceled and the period is over, but not yet swept: plan is still weaver
    assert plan_of(db, a) == "weaver"
    res = {}
    with db.system() as c:                         # a reactivation webhook in flight, holding the person's lock
        c.execute(text("SELECT * FROM billing_subscription_lock(CAST(:a AS uuid))"), {"a": a}).all()
        c.execute(text("SELECT billing_apply_subscription(CAST(:a AS uuid), 'weaver', 'active', :pe, NULL, :ts, 'evt_react', NULL)"),
                  {"a": a, "pe": clock.t + timedelta(days=30), "ts": clock.t})
        t = threading.Thread(target=lambda: res.update(n=svc.sweep()))
        t.start()
        time.sleep(0.7)
        assert t.is_alive()                        # the sweep is waiting for the lock, not racing past it
    t.join(10)
    assert res["n"] == 0 and plan_of(db, a) == "weaver" and sub_of(db, a) == ("weaver", "active")


# ---- metered overage (spec 5.3) ----
NOW = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)
SALT = b"billing-svc-salt"


@pytest.fixture()
def meter(db, ports, clock):
    from remediation.metering.entitlements import Entitlements
    from remediation.metering.ledger import Ledger
    led = Ledger(db, SALT)
    return SimpleNamespace(led=led, ent=Entitlements(ports, payments_enabled=True))


def use_up(led, aid, n):
    for _ in range(n):
        j = str(uuid.uuid4()); led.reserve(aid, j, NOW); led.consume(aid, j, NOW)


def can(meter, aid):
    return meter.ent.can(aid, "submit_job", now=NOW)


def test_paying_metered_plan_continues_past_allowance_and_reports_overage(db, ports, svc, prov, meter, owner):
    from remediation.service import Service
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    use_up(meter.led, a, 25)
    d = can(meter, a)
    assert d.allowed and d.detail == {"overage": True}
    job = str(uuid.uuid4())
    meter.led.reserve(a, job, NOW)                        # the ledger now lets it through
    assert not meter.led.is_overage(a, job)               # a reservation is not yet a consumed use
    fake = SimpleNamespace(job_account=Service.job_account, metered=True, _settler=lambda: ports.bind(SystemScope("settle")).ledger,
                           billing=BillingService(ports, PlaceholderProvider(SECRET, db=db)))
    Service._consume(fake, {"id": job, "account_id": a})
    assert meter.led.is_overage(a, job)
    assert owner(f"SELECT count(*) FROM billing_usage_reports WHERE idempotency_key='job:{job}'") == 1
    assert owner(f"SELECT overage FROM usage_events WHERE job_id='{job}' AND kind='reserve'") is True
    Service._consume(fake, {"id": job, "account_id": a})  # idempotent
    assert owner(f"SELECT count(*) FROM billing_usage_reports WHERE idempotency_key='job:{job}'") == 1


def test_use_inside_the_allowance_is_not_overage(db, svc, prov, meter, owner):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    j = str(uuid.uuid4()); meter.led.reserve(a, j, NOW); meter.led.consume(a, j, NOW)
    assert not meter.led.is_overage(a, j)


@pytest.mark.parametrize("mode", ["blocked", "prepaid"])
def test_blocked_and_prepaid_paid_plans_stop_at_the_allowance(db, svc, prov, meter, owner, mode):
    from remediation.metering.ledger import QuotaExhausted
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    use_up(meter.led, a, 25)
    owner(f"UPDATE plans SET overage_mode='{mode}' WHERE code='weaver'")
    try:
        d = can(meter, a)
        assert (d.allowed, d.code) == (False, "quota_exhausted")
        with pytest.raises(QuotaExhausted): meter.led.reserve(a, str(uuid.uuid4()), NOW)
    finally:
        owner("UPDATE plans SET overage_mode='metered' WHERE code='weaver'")


def test_metered_without_a_subscription_stops_at_the_allowance(db, meter, owner):
    a = mk(db)
    owner(f"INSERT INTO account_plans(account_id, plan_code) VALUES ('{a}', 'weaver')")
    use_up(meter.led, a, 25)
    assert can(meter, a).code == "quota_exhausted"
    from remediation.metering.ledger import QuotaExhausted
    with pytest.raises(QuotaExhausted): meter.led.reserve(a, str(uuid.uuid4()), NOW)


def test_past_due_stops_at_the_allowance_and_beyond_grace_is_free_behaviour(db, svc, prov, clock, meter):
    from remediation.metering.ledger import QuotaExhausted
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    send(svc, prov, "payment.failed", a, at=T0 + timedelta(days=1))
    use_up(meter.led, a, 25)
    assert can(meter, a).code == "quota_exhausted"           # inside grace: keeps the plan's allowance, no overage
    clock.t = T0 + timedelta(days=9)
    assert svc.sweep() == 1 and plan_of(db, a) == "hatchling"
    assert meter.led.status(a, NOW).allowance == 3 and can(meter, a).code == "quota_exhausted"
    with pytest.raises(QuotaExhausted): meter.led.reserve(a, str(uuid.uuid4()), NOW)


def test_canceled_subscription_gets_no_overage(db, svc, prov, meter):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    send(svc, prov, "subscription.canceled", a, "weaver", at=T0 + timedelta(minutes=1))
    assert plan_of(db, a) == "weaver"                        # until the period ends
    use_up(meter.led, a, 25)
    assert can(meter, a).code == "quota_exhausted"


def test_payments_disabled_metered_plan_says_payments_not_enabled(db, svc, prov, meter):
    a = mk(db)
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    use_up(meter.led, a, 25)
    meter.ent.payments_enabled = False
    assert can(meter, a).code == "payments_not_enabled"


# ---- HTTP ----
@pytest.fixture()
def client(db, svc, prov):
    fake = SimpleNamespace(db=db, ledger=None, billing=svc)
    app = create_app(fake, SimpleNamespace(issuer="x"), "https://api.test", None)
    return TestClient(app, base_url="https://api.test", raise_server_exceptions=False)


def hook(client, prov, aid, kind="checkout.completed", plan="weaver", at=T0, eid=None):
    h, b = prov.simulate(kind, aid, plan, now=at, event_id=eid)
    return client.post("/webhooks/billing/placeholder", content=b, headers=h)


def test_webhook_applies_and_duplicate_is_200(db, client, prov):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0, event_id="evt_http1")
    assert client.post("/webhooks/billing/placeholder", content=b, headers=h).status_code == 200
    assert client.post("/webhooks/billing/placeholder", content=b, headers=h).status_code == 200
    assert plan_of(db, a) == "weaver" and audits(db, a, "billing.subscription_changed") == 1


def test_webhook_tampered_or_unsigned_is_400_and_no_state_change(db, client, prov):
    a = mk(db)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0)
    for headers, body in ((h, b.replace(b"weaver", b"king")), ({}, b), ({**h, "x-placeholder-signature": "0" * 64}, b), (h, b"")):
        r = client.post("/webhooks/billing/placeholder", content=body, headers=headers)
        assert r.status_code == 400 and r.json() == {"error": "bad_signature"}
    assert plan_of(db, a) is None and sub_of(db, a) is None


def test_webhook_unknown_provider_404(db, client, prov):
    assert client.post("/webhooks/billing/other", content=b"{}").status_code == 404


def test_webhook_oversize_413(client, prov):
    r = client.post("/webhooks/billing/placeholder", content=b"x" * (MAX_WEBHOOK_BYTES + 1))
    assert r.status_code == 413
    r = client.post("/webhooks/billing/placeholder", content=iter([b"x" * MAX_WEBHOOK_BYTES, b"y"]))     # no content-length
    assert r.status_code == 413


def test_webhook_applies_off_the_event_loop(db, svc, prov, monkeypatch):
    import asyncio
    a = mk(db)
    seen = {}
    real = svc.apply_event
    def spy(ev):
        try: asyncio.get_running_loop(); seen["on_loop"] = True
        except RuntimeError: seen["on_loop"] = False
        real(ev)
    monkeypatch.setattr(svc, "apply_event", spy)
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, "https://api.test"))
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0)
    assert TestClient(app).post("/webhooks/billing/placeholder", content=b, headers=h).status_code == 200
    assert seen == {"on_loop": False} and plan_of(db, a) == "weaver"


def test_rate_limit_is_spent_only_after_the_cheap_rejects(svc):
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, "https://api.test", RateLimiter(rate=1, per=3600)))
    c = TestClient(app)
    assert [c.post("/webhooks/billing/placeholder", content=b"x" * (MAX_WEBHOOK_BYTES + 1)).status_code for _ in range(3)] == [413] * 3
    assert c.post("/webhooks/billing/other", content=b"{}").status_code == 404
    assert c.post("/webhooks/billing/placeholder", content=b"{}").status_code == 400      # the one token
    assert c.post("/webhooks/billing/placeholder", content=b"{}").status_code == 429


def test_webhook_rate_limited(db, svc, prov):
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, "https://api.test", RateLimiter(rate=2, per=3600)))
    c = TestClient(app)
    codes = [c.post("/webhooks/billing/placeholder", content=b"{}").status_code for _ in range(4)]
    assert codes == [400, 400, 429, 429]


def test_webhook_internal_error_is_generic_500_without_leak(db, svc, prov, monkeypatch, caplog):
    a = mk(db)
    monkeypatch.setattr(svc, "_process", lambda e: (_ for _ in ()).throw(RuntimeError("SECRET-DETAIL postgres://u:p@h/db")))
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, "https://api.test"))
    c = TestClient(app, raise_server_exceptions=False)
    h, b = prov.simulate("checkout.completed", a, "weaver", now=T0)
    r = c.post("/webhooks/billing/placeholder", content=b, headers=h)
    assert r.status_code == 500 and r.json() == {"error": "internal"} and "SECRET" not in r.text


def test_webhook_non_badsignature_parse_error_is_500(ports, svc):
    class Boom(PlaceholderProvider):
        def parse_webhook(self, headers, body): raise KeyError("leaky-internal")
    s = BillingService(ports, Boom(SECRET))
    app = FastAPI(); app.include_router(billing_router(s, lambda r: None, "https://api.test"))
    r = TestClient(app, raise_server_exceptions=False).post("/webhooks/billing/placeholder", content=b"{}")
    assert r.status_code == 500 and "leaky" not in r.text


def test_null_provider_endpoints_409_and_webhook_404(db, ports):
    s = BillingService(ports, NullProvider())
    a = mk(db)
    app = FastAPI(); app.include_router(billing_router(s, lambda r: SimpleNamespace(account_id=a), "https://api.test"))
    c = TestClient(app, raise_server_exceptions=False)
    for r in (c.post("/v1/billing/checkout", json={"plan_code": "weaver"}), c.get("/v1/billing/portal")):
        assert r.status_code == 409 and r.json() == {"error": "payments_not_enabled"}
    assert c.post("/webhooks/billing/none", content=b"{}").status_code == 404
    assert c.post("/webhooks/billing/placeholder", content=b"{}").status_code == 404


def test_checkout_and_portal_routes(db, svc):
    a = mk(db)
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: SimpleNamespace(account_id=a), "https://api.test"))
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/v1/billing/checkout", json={"plan_code": "weaver"})
    assert r.status_code == 200 and r.json()["url"].startswith("https://")
    assert c.post("/v1/billing/checkout", json={"plan_code": "hatchling"}).status_code == 422
    assert c.get("/v1/billing/portal").json()["url"].startswith("https://")


def test_checkout_requires_a_person(db, svc):
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: SimpleNamespace(account_id=None), "https://api.test"))
    from remediation.auth import AuthError
    @app.exception_handler(AuthError)
    async def h(request, e): return __import__("fastapi").responses.JSONResponse({"error": e.error}, e.status)
    assert TestClient(app).post("/v1/billing/checkout", json={"plan_code": "weaver"}).status_code == 403
