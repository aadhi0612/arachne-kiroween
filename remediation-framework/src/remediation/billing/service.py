"""Billing service: checkout, and applying provider webhook events to the person's subscription and plan.

Events are recorded in the inbox first (committed on its own) and applied in a second transaction that also marks them
processed, so a crash between the two is retried by the provider instead of lost. A person's events serialise on an
advisory lock and apply only when strictly newer by (provider event time, event id); stale or replayed ones change
nothing. The plan in `account_plans` follows the subscription:
active/trialing -> the plan; past_due -> the plan until a 7-day grace ends; canceled -> the plan until the period end;
afterwards Hatchling. `sweep` performs the time-based reversions (the worker calls it periodically).
"""
from __future__ import annotations
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .provider import BillingEvent, CheckoutSession

log = logging.getLogger(__name__)
GRACE = timedelta(days=7)
FREE_PLAN = "hatchling"
_STATUSES = frozenset({"trialing", "active", "past_due", "canceled"})


@dataclass(frozen=True)
class CheckoutUrls:
    success: str
    cancel: str


class UnknownPlan(ValueError):
    """The requested plan is not a purchasable plan."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BillingService:
    def __init__(self, db, provider, ledger=None, clock: Callable[[], datetime] = _utcnow):
        self.db, self.provider, self.ledger, self.clock = db, provider, ledger, clock

    @property
    def enabled(self) -> bool:
        return self.provider.name != "none"

    # -- customer-facing ----------------------------------------------------------------------------------------
    def checkout(self, account_id: str, plan_code: str, urls: CheckoutUrls) -> CheckoutSession:
        aid = str(account_id)
        with self.db.account(aid) as c:
            plan = c.execute(text("SELECT code FROM plans WHERE code = :c AND code <> :f"),
                             {"c": plan_code, "f": FREE_PLAN}).first()
            email = c.execute(text("SELECT email FROM accounts WHERE id = :a"), {"a": aid}).scalar()
        if plan is None: raise UnknownPlan(plan_code)
        self._ensure_customer(aid, email)
        s = self.provider.start_checkout(aid, plan_code, urls.success, urls.cancel)
        self.db.audit(None, f"account:{aid}", "billing.checkout_started", aid, {"plan": plan_code, "provider": self.provider.name})
        return s

    def portal(self, account_id: str, return_url: str) -> str:
        aid = str(account_id)
        with self.db.account(aid) as c:
            email = c.execute(text("SELECT email FROM accounts WHERE id = :a"), {"a": aid}).scalar()
        self._ensure_customer(aid, email)
        return self.provider.portal_url(aid, return_url)

    def _ensure_customer(self, aid: str, email: str | None) -> None:
        with self.db.account(aid) as c:
            have = c.execute(text("SELECT 1 FROM billing_customers WHERE account_id = :a"), {"a": aid}).first()
        if have: return
        cid = self.provider.create_customer(aid, email or "")
        with self.db.system() as c:
            c.execute(text("SELECT billing_upsert_customer(CAST(:a AS uuid), :p, :c)"),
                      {"a": aid, "p": self.provider.name, "c": cid})

    # -- webhooks -----------------------------------------------------------------------------------------------
    def apply_event(self, event: BillingEvent) -> None:
        payload = json.dumps({"id": event.id, "type": event.type, "account_id": event.account_id, "plan_code": event.plan_code,
                              "status": event.status, "period_end": event.period_end.isoformat() if event.period_end else None,
                              "occurred_at": event.occurred_at.isoformat() if isinstance(event.occurred_at, datetime) else None})
        prov = self.provider.name
        with self.db.system() as c:
            todo = c.execute(text("SELECT billing_record_event(:p, :e, CAST(:d AS jsonb))"),
                             {"p": prov, "e": event.id, "d": payload}).scalar()
        if not todo: return            # already processed: a duplicate delivery
        try:
            self._process(event)
        except IntegrityError as e:
            if getattr(getattr(e, "orig", None), "sqlstate", None) != "23503": raise
            self._ignore(event, "unknown_account_or_plan")      # permanent: retrying cannot help
            return

    def _ignore(self, event: BillingEvent, reason: str) -> None:
        with self.db.system() as c:
            c.execute(text("SELECT billing_mark_event_processed(:p, :e)"), {"p": self.provider.name, "e": event.id})
        self.db.audit(None, f"billing:{self.provider.name}", "billing.event_ignored", event.id, {"reason": reason})

    def _process(self, event: BillingEvent) -> None:
        try: aid = str(uuid.UUID(event.account_id))
        except (ValueError, AttributeError, TypeError): return self._ignore(event, "bad_account_id")
        status = event.status
        if status not in _STATUSES: return self._ignore(event, "bad_status")
        ts = event.occurred_at          # the provider's own event time, never the arrival time: a retry keeps its original
        if not isinstance(ts, datetime) or ts.tzinfo is None: return self._ignore(event, "missing_event_time")
        now = self.clock()
        with self.db.system() as c:
            cur = c.execute(text("SELECT * FROM billing_subscription_lock(CAST(:a AS uuid))"), {"a": aid}).mappings().first()
            plan = event.plan_code or (cur["plan_code"] if cur else FREE_PLAN)
            period_end = event.period_end or (cur["current_period_end"] if cur else None)
            grace = None
            if status == "past_due":
                grace = cur["grace_until"] if cur and cur["status"] == "past_due" and cur["grace_until"] else ts + GRACE
            applied = c.execute(text("SELECT billing_apply_subscription(CAST(:a AS uuid), :p, :s, :pe, :sub, :ts, :eid, :g)"),
                                {"a": aid, "p": plan, "s": status, "pe": period_end, "sub": None, "ts": ts, "eid": event.id,
                                 "g": grace}).scalar()
            effective = plan if _entitled(status, period_end, grace, now) else FREE_PLAN
            if applied:
                c.execute(text("SELECT billing_set_plan(CAST(:a AS uuid), :p)"), {"a": aid, "p": effective})
            c.execute(text("SELECT billing_mark_event_processed(:p, :e)"), {"p": self.provider.name, "e": event.id})
        if applied:
            self.db.audit(None, f"billing:{self.provider.name}", "billing.subscription_changed", aid,
                          {"event": event.id, "status": status, "plan": plan, "effective_plan": effective})
        else:
            reason = "duplicate" if cur and cur["last_event_id"] == event.id else "stale"
            self.db.audit(None, f"billing:{self.provider.name}", "billing.event_ignored", aid,
                          {"event": event.id, "reason": reason})

    def report_overage(self, account_id: str, job_id: str) -> None:
        """Tell the provider about one metered overage use (idempotent by job); never raises into the caller."""
        if not self.enabled: return
        try:
            self.provider.report_usage(str(account_id), 1, f"job:{job_id}")
        except Exception as e:
            log.error("billing usage report failed for job %s: %s", job_id, type(e).__name__)

    def sweep(self, now: datetime | None = None) -> int:
        """Revert people whose grace or paid period has run out to Hatchling. Returns how many changed."""
        with self.db.system() as c:
            ids = [str(r[0]) for r in c.execute(text("SELECT billing_expire(:n)"), {"n": now or self.clock()})]
        for aid in ids:
            self.db.audit(None, f"billing:{self.provider.name}", "billing.plan_expired", aid, {"plan": FREE_PLAN})
        return len(ids)


def overage_allowed(status: str) -> bool:
    """Metered overage past the allowance is only for a paying (active/trialing) subscription."""
    return status in ("active", "trialing")


def _entitled(status: str, period_end, grace, now: datetime) -> bool:
    if status in ("active", "trialing"): return True
    if status == "past_due": return grace is not None and now < grace
    return period_end is not None and now < period_end          # canceled: until the paid period ends
