"""Ledger client against real Postgres as rem_app: concurrency, month boundary, key derivation, reaper."""
import datetime as dt
import threading
import uuid

import pytest
from sqlalchemy import text

from remediation import obs
from remediation.accounts.store import AccountStore
from remediation.metering.ledger import JobAlreadySettled, Ledger, QuotaExhausted

SALT = b"ledger-test-salt"
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


@pytest.fixture()
def acc(db):
    return AccountStore(db, SALT)


@pytest.fixture()
def led(db):
    return Ledger(db, SALT)


def _mk(acc, email=None, provider="github"):
    email = email or f"u{uuid.uuid4().hex[:10]}@example.com"
    return acc.sign_in(provider, str(uuid.uuid4().int)[:12], email, True, "T").id


def _job():
    return str(uuid.uuid4())


def test_fifty_parallel_reserves_exactly_three_win(acc, led):
    aid = _mk(acc)
    results, barrier = [], threading.Barrier(50)

    def go():
        barrier.wait()
        try:
            led.reserve(aid, _job(), NOW)
            results.append("ok")
        except QuotaExhausted:
            results.append("exhausted")
        except Exception as e:  # noqa: BLE001
            results.append(repr(e))

    ts = [threading.Thread(target=go) for _ in range(50)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count("ok") == 3 and results.count("exhausted") == 47, results
    s = led.status(aid, NOW)
    assert (s.reserved, s.remaining, s.consumed) == (3, 0, 0)


def test_month_boundary_counts_in_reserve_month(acc, led):
    aid = _mk(acc)
    dec, jan = dt.datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC), dt.datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)
    j = _job()
    led.reserve(aid, j, dec)
    assert led.consume(aid, j, jan) is True
    sd, sj = led.status(aid, dec), led.status(aid, jan)
    assert (sd.consumed, sd.remaining) == (1, 2)
    assert (sj.consumed, sj.remaining) == (0, 3)
    assert sj.resets_at == dt.datetime(2026, 2, 1, tzinfo=UTC)


def test_retry_same_job_does_not_double_reserve(acc, led):
    aid = _mk(acc)
    j = _job()
    led.reserve(aid, j, NOW)
    led.reserve(aid, j, NOW)
    assert led.status(aid, NOW).reserved == 1
    led.consume(aid, j, NOW)
    with pytest.raises(JobAlreadySettled):
        led.reserve(aid, j, NOW)


def test_release_after_pr_failure_restores_slot(acc, led):
    aid = _mk(acc)
    js = [_job() for _ in range(3)]
    for j in js:
        led.reserve(aid, j, NOW)
    with pytest.raises(QuotaExhausted) as ei:
        led.reserve(aid, _job(), NOW)
    assert ei.value.resets_at == dt.datetime(2026, 11, 1, tzinfo=UTC)
    led.release(aid, js[0], "pr failed")
    assert led.status(aid, NOW).remaining == 1
    led.reserve(aid, _job(), NOW)


def test_two_email_variants_share_allowance(acc, led):
    a = _mk(acc, "bob@x.com")
    b = _mk(acc, "bob+x@x.com")
    for _ in range(2):
        j = _job()
        led.reserve(a, j, NOW)
        led.consume(a, j, NOW)
    led.reserve(b, _job(), NOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(b, _job(), NOW)
    assert led.status(b, NOW).consumed == 2


def test_keys_never_constant(acc, led):
    a, b = _mk(acc), _mk(acc)
    (ea, ia), (eb, ib) = led.keys_for(a), led.keys_for(b)
    assert ia != ib and ea != eb
    # no identities: the fallback is per-account, not shared
    with acc.db.account(a) as c:
        c.execute(text("DELETE FROM identities"))
    with acc.db.account(b) as c:
        c.execute(text("DELETE FROM identities"))
    assert led.keys_for(a)[1] != led.keys_for(b)[1]
    for _ in range(3):
        led.reserve(a, _job(), NOW)
    led.reserve(b, _job(), NOW)  # b unaffected by a's exhausted allowance


def test_consume_after_release_returns_false_and_counts_metric(acc, led):
    aid = _mk(acc)
    j = _job()
    led.reserve(aid, j, NOW)
    led.release(aid, j, "reaped")
    before = obs.USAGE_LOST_CONSUME._value.get()
    assert led.consume(aid, j, NOW) is False
    assert obs.USAGE_LOST_CONSUME._value.get() == before + 1
    assert led.status(aid, NOW).consumed == 0


def test_reservation_metrics(acc, led):
    aid = _mk(acc)
    ok0 = obs.USAGE_RESERVATIONS.labels("ok")._value.get()
    ex0 = obs.USAGE_RESERVATIONS.labels("exhausted")._value.get()
    for _ in range(3):
        led.reserve(aid, _job(), NOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), NOW)
    assert obs.USAGE_RESERVATIONS.labels("ok")._value.get() == ok0 + 3
    assert obs.USAGE_RESERVATIONS.labels("exhausted")._value.get() == ex0 + 1


def test_reap_releases_stale_but_respects_keep_and_hold(acc, led):
    aid = _mk(acc)
    old = NOW - dt.timedelta(hours=2)
    stale, kept, held = _job(), _job(), _job()
    for j in (stale, kept, held):
        led.reserve(aid, j, old)
    led.mark_awaiting(aid, held)
    assert led.reap(NOW, keep=[kept]) >= 1  # (global sweep) our stale one; kept and held are spared
    assert led.status(aid, NOW).reserved == 2
    assert led.consume(aid, stale, NOW) is False
    assert led.consume(aid, kept, NOW) is True
    assert led.status(aid, NOW).reserved == 1  # only the held one remains
    # past the hold age (7 days after the reserve) the awaiting reservation is reaped too
    assert led.reap(old + dt.timedelta(days=7, minutes=1)) >= 1
    assert led.status(aid, NOW).reserved == 0


def test_request_and_grant(acc, led):
    aid = _mk(acc)
    for _ in range(3):
        led.reserve(aid, _job(), NOW)
    rid = led.request_more(aid, "need more")
    led.grant(rid, 5, "admin@x", NOW)
    assert led.status(aid, NOW).allowance == 8
    led.reserve(aid, _job(), NOW)
