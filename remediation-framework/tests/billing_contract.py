"""Provider-neutral billing contract suite. `run_contract(provider_factory, hooks=None)` works for any BillingProvider.

Webhook checks need a way to mint valid webhooks and to know which headers carry the signature and timestamp; that is
what `ContractHooks` supplies (default: the placeholder provider's `simulate` and header names)."""
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from remediation.billing import BadSignature


def _default_simulate(provider, event_type, account_id, plan_code=None, now=None, event_id=None):
    return provider.simulate(event_type, account_id, plan_code, now=now, event_id=event_id)


@dataclass
class ContractHooks:
    signature_header: str = "x-placeholder-signature"
    timestamp_header: str = "x-placeholder-timestamp"
    # (provider, event_type, account_id, plan_code, now, event_id) -> (headers, body)
    simulate: Callable = _default_simulate
    # optional (provider, idempotency_key) -> number of stored usage reports for that key
    usage_count: Callable | None = None


def _rejects(p, headers, body, why):
    try:
        p.parse_webhook(headers, body)
    except BadSignature:
        return
    except Exception as ex:   # must be exactly BadSignature, never another exception on unauthenticated input
        raise AssertionError(f"{why}: raised {type(ex).__name__}, not BadSignature")
    raise AssertionError(f"{why}: webhook should have been rejected")


def run_contract(provider_factory, hooks: ContractHooks | None = None):
    hooks = hooks or ContractHooks()
    p = provider_factory()
    acct = str(uuid.uuid4())
    sim = lambda t, plan="weaver", now=None, eid=None: hooks.simulate(p, t, acct, plan, now, eid)
    assert p.name

    # checkout
    s = p.start_checkout(acct, "weaver", "https://app.example/ok", "https://app.example/no")
    assert s.url.startswith("https://") and s.id
    assert p.portal_url(acct, "https://app.example/back").startswith("https://")
    assert p.create_customer(acct, "a@example.com")

    # valid webhooks parse; same event id parsed twice yields equal events
    h, body = sim("checkout.completed", eid="evt_fixed")
    e1, e2 = p.parse_webhook(h, body), p.parse_webhook(dict(h), bytes(body))
    assert e1 == e2 and e1.id == "evt_fixed" and e1.account_id == acct and e1.plan_code == "weaver"
    assert e1.status == "active" and e1.period_end is not None
    for t, st in (("payment.failed", "past_due"), ("subscription.canceled", "canceled")):
        ev = p.parse_webhook(*sim(t))
        assert ev.type == t and ev.status == st

    sig, tsh = hooks.signature_header, hooks.timestamp_header
    # bad / tampered / missing / malformed signatures
    _rejects(p, {**h, sig: "0" * 64}, body, "wrong signature")
    _rejects(p, h, body.replace(b"weaver", b"king"), "tampered body")
    _rejects(p, {}, body, "no headers")
    _rejects(p, {k: v for k, v in h.items() if k != sig}, body, "missing signature")
    _rejects(p, {**h, sig: ""}, body, "empty signature")
    _rejects(p, {**h, sig: "é" * 64}, body, "non-ascii signature")
    _rejects(p, {**h, sig: h[sig].upper()}, body, "uppercased signature") if h[sig] != h[sig].upper() else None
    _rejects(p, {**h, tsh: "not-a-number"}, body, "garbage timestamp")
    _rejects(p, {**h, tsh: "9" * 400}, body, "oversized timestamp")
    _rejects(p, {**h, tsh: "9" * 5000}, body, "huge timestamp")
    _rejects(p, h, b"\xff\xfe garbage", "garbage body")
    _rejects(p, h, b"", "empty body")

    # the timestamp is covered by the signature: a fresh timestamp on an old signed message must not verify
    now = datetime.now(timezone.utc)
    h_old, b_old = sim("checkout.completed", now=now - timedelta(minutes=10))
    _rejects(p, h_old, b_old, "expired (past skew)")
    h_cur, _ = sim("checkout.completed", now=now)
    _rejects(p, {**h_old, tsh: h_cur[tsh]}, b_old, "timestamp replaced, signature kept")
    h_fut, b_fut = sim("checkout.completed", now=now + timedelta(minutes=10))
    _rejects(p, h_fut, b_fut, "future skew")

    # usage reports: idempotent by key
    key = f"k-{uuid.uuid4()}"
    p.report_usage(acct, 1, key)
    p.report_usage(acct, 1, key)
    if hooks.usage_count:
        assert hooks.usage_count(p, key) == 1, "report_usage must be idempotent by key"
    p.cancel(acct)
