"""Provider-neutral billing contract suite. `run_contract(provider_factory)` works for any BillingProvider that also
exposes `simulate(event_type, account_id, plan_code=None, now=None) -> (headers, body)` to mint valid webhooks."""
import uuid
from datetime import datetime, timedelta, timezone


def run_contract(provider_factory):
    p = provider_factory()
    acct = str(uuid.uuid4())
    assert p.name

    # checkout
    s = p.start_checkout(acct, "weaver", "https://app.example/ok", "https://app.example/no")
    assert s.url.startswith("https://") and s.id
    assert p.portal_url(acct, "https://app.example/back").startswith("https://")
    assert p.create_customer(acct, "a@example.com")

    # webhooks: valid ones parse, same event id parsed twice yields equal events
    h, body = p.simulate("checkout.completed", acct, "weaver", event_id="evt_fixed")
    e1, e2 = p.parse_webhook(h, body), p.parse_webhook(dict(h), bytes(body))
    assert e1 == e2 and e1.id == "evt_fixed" and e1.account_id == acct and e1.plan_code == "weaver"
    assert e1.status == "active" and e1.period_end is not None
    for t, st in (("payment.failed", "past_due"), ("subscription.canceled", "canceled")):
        hh, bb = p.simulate(t, acct, "weaver")
        ev = p.parse_webhook(hh, bb)
        assert ev.type == t and ev.status == st

    # bad signature, tampered body, expired timestamp, missing headers are rejected
    bad = {k: ("0" * 64 if "signature" in k else v) for k, v in h.items()}
    for hdrs, b in ((bad, body), (h, body.replace(b"weaver", b"king")), ({}, body)):
        try: p.parse_webhook(hdrs, b)
        except Exception as ex: assert type(ex).__name__ == "BadSignature"
        else: raise AssertionError("webhook should have been rejected")
    old = datetime.now(timezone.utc) - timedelta(minutes=10)
    h_old, b_old = p.simulate("checkout.completed", acct, "weaver", now=old)
    try: p.parse_webhook(h_old, b_old)
    except Exception as ex: assert type(ex).__name__ == "BadSignature"
    else: raise AssertionError("expired webhook should have been rejected")

    # usage reports: idempotent by key, repeatable without error
    key = f"k-{uuid.uuid4()}"
    p.report_usage(acct, 1, key)
    p.report_usage(acct, 1, key)
    p.cancel(acct)
