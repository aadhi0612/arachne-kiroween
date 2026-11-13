"""Billing service: checkout, and applying provider webhook events to the person's subscription and plan.

Every read and write goes through the storage ports (`BillingService(store, provider)`): the person's own scope for
checkout and portal reads, SystemScope for what the webhook and the sweep do (the BillingRepo writes are system only).
Events are recorded in the inbox first and applied in a second step that also marks them processed, so a crash between
the two is retried by the provider instead of lost. A person's events apply only when strictly newer by (provider
event time, event id); stale or replayed ones change nothing (the repo serialises them: an advisory lock on Postgres,
version conditions on items). The person's plan follows the subscription:
active/trialing -> the plan; past_due -> the plan until a 7-day grace ends; canceled -> the plan until the period end;
afterwards Hatchling. `sweep` performs the time-based reversions (the worker calls it periodically).
Audit events about a person carry `account_id`, so on the item backends they land on that person's chain.
"""
from __future__ import annotations
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from ..store.item.billing import UnknownAccountOrPlan
from ..store.scopes import PersonScope, SystemScope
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


class InvalidEvent(ValueError):
    """A signed webhook whose event id can never be stored (empty, too long, or holding `#`, which would reach another
    key): permanent, so the endpoint answers 400 rather than a retryable 500."""


MAX_EVENT_ID = 255


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class BillingService:
    def __init__(self, store, provider, clock: Callable[[], datetime] = _utcnow):
        """`store` is None when the service runs unmetered (no identity salt, non-prod): billing is then off whatever
        the provider, so checkout and portal answer payments_not_enabled, webhooks 404 and the sweep does nothing."""
        self.store, self.provider, self.clock = store, provider, clock

    @property
    def enabled(self) -> bool:
        return self.provider.name != "none" and self.store is not None

    def _system(self):
        return self.store.bind(SystemScope("billing"))

    def _audit(self, actor: str, action: str, resource: str, detail: dict, account_id: str | None = None) -> None:
        self.store.audit(None, actor, action, resource, detail, account_id=account_id)

    # -- customer-facing ----------------------------------------------------------------------------------------
    def checkout(self, account_id: str, plan_code: str, urls: CheckoutUrls) -> CheckoutSession:
        aid = str(account_id)
        mine = self.store.bind(PersonScope(aid))
        plan = mine.plans.get(plan_code) if isinstance(plan_code, str) and plan_code and "#" not in plan_code else None
        if plan is None or plan_code == FREE_PLAN: raise UnknownPlan(plan_code)
        self._ensure_customer(aid, mine.accounts.get(aid).email)
        s = self.provider.start_checkout(aid, plan_code, urls.success, urls.cancel)
        self._audit(f"account:{aid}", "billing.checkout_started", aid, {"plan": plan_code, "provider": self.provider.name},
                    account_id=aid)
        return s

    def portal(self, account_id: str, return_url: str) -> str:
        aid = str(account_id)
        self._ensure_customer(aid, self.store.bind(PersonScope(aid)).accounts.get(aid).email)
        return self.provider.portal_url(aid, return_url)

    def _ensure_customer(self, aid: str, email: str | None) -> None:
        if self.store.bind(PersonScope(aid)).billing.get_customer(aid): return
        cid = self.provider.create_customer(aid, email or "")
        self._system().billing.put_customer(aid, self.provider.name, cid)

    # -- webhooks -----------------------------------------------------------------------------------------------
    def apply_event(self, event: BillingEvent) -> None:
        if not isinstance(event.id, str) or not event.id or len(event.id) > MAX_EVENT_ID or "#" in event.id:
            raise InvalidEvent("unusable event id")
        payload = {"id": event.id, "type": event.type, "account_id": event.account_id, "plan_code": event.plan_code,
                   "status": event.status, "period_end": event.period_end.isoformat() if event.period_end else None,
                   "occurred_at": event.occurred_at.isoformat() if isinstance(event.occurred_at, datetime) else None}
        todo = self._system().billing.record_event(self.provider.name, event.id, payload, self.clock())
        if not todo: return            # already processed: a duplicate delivery
        try:
            self._process(event)
        except UnknownAccountOrPlan:
            self._ignore(event, "unknown_account_or_plan")      # permanent: retrying cannot help

    def _ignore(self, event: BillingEvent, reason: str) -> None:
        self._system().billing.mark_processed(self.provider.name, event.id, self.clock())
        self._audit(f"billing:{self.provider.name}", "billing.event_ignored", event.id, {"reason": reason})

    def _process(self, event: BillingEvent) -> None:
        try: aid = str(uuid.UUID(event.account_id))
        except (ValueError, AttributeError, TypeError): return self._ignore(event, "bad_account_id")
        status = event.status
        if status not in _STATUSES: return self._ignore(event, "bad_status")
        ts = event.occurred_at          # the provider's own event time, never the arrival time: a retry keeps its original
        if not isinstance(ts, datetime) or ts.tzinfo is None: return self._ignore(event, "missing_event_time")
        now, decided = self.clock(), {}

        def effective(merged: dict) -> str:
            eff = merged["plan_code"] if _entitled(merged["status"], merged["current_period_end"],
                                                   merged["grace_until"], now) else FREE_PLAN
            decided.update(plan=merged["plan_code"], effective=eff)
            return eff

        result = self._system().billing.apply_subscription(aid, self.provider.name, event.id, ts, event.plan_code,
                                                           status, event.period_end, effective, grace=GRACE)
        actor = f"billing:{self.provider.name}"
        if result == "applied":
            self._audit(actor, "billing.subscription_changed", aid, {"event": event.id, "status": status,
                        "plan": decided["plan"], "effective_plan": decided["effective"]}, account_id=aid)
        else:
            self._audit(actor, "billing.event_ignored", aid, {"event": event.id, "reason": result}, account_id=aid)

    def report_overage(self, account_id: str, job_id: str) -> None:
        """Tell the provider about one metered overage use (idempotent by job); never raises into the caller."""
        if not self.enabled: return
        try:
            self.provider.report_usage(str(account_id), 1, f"job:{job_id}")
        except Exception as e:
            log.error("billing usage report failed for job %s: %s", job_id, type(e).__name__)

    def sweep(self, now: datetime | None = None) -> int:
        """Revert people whose grace or paid period has run out to Hatchling. Returns how many changed (0, silently,
        when billing is not configured)."""
        if self.store is None: return 0
        def expired(aid: str) -> None:
            self._audit(f"billing:{self.provider.name}", "billing.plan_expired", aid, {"plan": FREE_PLAN}, account_id=aid)
        return self._system().billing.expire(now or self.clock(), on_expired=expired)


def overage_allowed(status: str) -> bool:
    """Metered overage past the allowance is only for a paying (active/trialing) subscription."""
    return status in ("active", "trialing")


def _entitled(status: str, period_end, grace, now: datetime) -> bool:
    if status in ("active", "trialing"): return True
    if status == "past_due": return grace is not None and now < grace
    return period_end is not None and now < period_end          # canceled: until the paid period ends
