"""PlanRepo and BillingRepo on the ItemStore (spec 1.2 billing table, 2.3, 2.4).

Items (billing table):
  PLAN#<code>/PLAN                 the catalog of migrations 0004/0005: name, included_uses, repo_limit, seat_limit,
                                   overage_mode, price_note, features, v; GSI1 `PLANS` / <code> (listing)
  A#a/PLAN                         plan_code, since, v (absent = Hatchling); only billing writes it
  A#a/CUSTOMER                     provider, provider_customer_id
  A#a/SUB                          the one subscription per person: plan_code, status, current_period_end, grace_until,
                                   order_key, last_event_id, v; while past_due / canceled also `expires_at` and GSI1
                                   `EXP#<shard>` / <expires_at> (the expiry sweep's index)
  A#a/INVOICE#<id> + INV#<id>/INV  invoice mirror; the sentinel holds the owning account_id
  BEV#<provider>#<event_id>/BEV    webhook inbox: payload, received_at, processed_at; ttl 400 days after processed
  UREP#<key>/UREP                  placeholder usage reports (idempotency key -> account_id, qty)

Webhook ordering (billing_apply_subscription): `order_key = <provider event time, UTC epoch microseconds, 20 digits>
#<event_id>` compared as one string (byte order). One transaction updates the subscription (condition `order_key <
:new` and `v = :read` / not yet existing), the account plan (written only when the effective plan changes, as
billing_set_plan; otherwise ConditionChecked at the version read), ConditionChecks that the plan and the person exist
(the foreign keys of the legacy tables) and marks the inbox event processed. The per-person advisory lock of
billing_subscription_lock is replaced by those version conditions: whatever commits in between cancels the
transaction, which re-reads and decides again. A stale or replayed event changes nothing but is marked processed.

The grace carry-over and the defaults (plan, period end) come from the subscription read inside that loop, so the
caller cannot compute the effective plan ahead of time: `effective_plan` is the caller's rule, called with the merged
subscription ({plan_code, status, current_period_end, grace_until}) and returning that plan or Hatchling.

Expiry (billing_expire): GSI1 `EXP#<shard>` with `expires_at <= now` is a hint; per person a strongly consistent
re-read and one transaction: account plan -> hatchling (condition `plan_code <> hatchling AND v = :read`) and the
subscription conditioned on `order_key = :read AND status IN (past_due, canceled) AND expires_at <= :now` (it also
leaves the index). A reactivation committed in between changes the order_key: the sweep cancels and skips that person.
"""
from __future__ import annotations

import datetime as dt
import logging
import time
from collections.abc import Callable, Iterable

from remediation.store import keys
from remediation.store.errors import Busy, ConditionFailed, ScopeViolation, TransactionConflict
from remediation.store.item.accounts import _epoch, iso
from remediation.store.item.ledger import RETRY_BUDGET, full_jitter
from remediation.store.items import (
    Add,
    And,
    Check,
    Eq,
    Exists,
    In,
    ItemStore,
    Le,
    Lt,
    Ne,
    NotExists,
    Or,
    Put,
    Remove,
    Set,
    Update,
)
from remediation.store.scopes import Scope, check_billing_call, check_plan_call

LOG = logging.getLogger("remediation.billing")
UTC = dt.timezone.utc
FREE_PLAN = "hatchling"
STATUSES = ("trialing", "active", "past_due", "canceled")
LAPSING = ("past_due", "canceled")  # the states that can run out (grace end, paid period end)
OVERAGE_MODES = ("blocked", "metered", "prepaid")
GRACE = dt.timedelta(days=7)  # past_due keeps the plan this long after the first failed payment
INBOX_TTL = dt.timedelta(days=400)  # a processed inbox event is kept this long [spec 1.2, my call]
EXPIRY_SHARDS = 8
EPOCH_ISO = iso(dt.datetime(1970, 1, 1, tzinfo=UTC))  # canceled with no paid period: due at once
PLANS_INDEX = "PLANS"

# migrations 0004 + 0005 (0008 adds no plans). Prices are not set yet: only Hatchling's numbers are decided.
PLANS: list[dict] = [
    {"code": "hatchling", "name": "Hatchling", "included_uses": 3, "repo_limit": 3, "seat_limit": 1,
     "overage_mode": "blocked", "price_note": "free", "features": {"auto_safe": False}},
    {"code": "weaver", "name": "Weaver", "included_uses": 25, "repo_limit": 10, "seat_limit": 1,
     "overage_mode": "metered", "price_note": "TBD", "features": {"auto_safe": False}},
    {"code": "warden", "name": "Warden", "included_uses": 100, "repo_limit": 50, "seat_limit": 10,
     "overage_mode": "metered", "price_note": "TBD", "features": {"sso": True, "auto_safe": True}},
    {"code": "king", "name": "King", "included_uses": 500, "repo_limit": 200, "seat_limit": 50,
     "overage_mode": "metered", "price_note": "TBD",
     "features": {"sso": True, "dedicated_runner": True, "auto_safe": True}},
]
PLAN_FIELDS = ("code", "name", "included_uses", "repo_limit", "seat_limit", "overage_mode", "price_note", "features")


class UnknownAccountOrPlan(LookupError):
    """The event names a person or a plan that does not exist (the legacy foreign-key violation): permanent."""


def order_key(event_ts: dt.datetime, event_id: str) -> str:
    """`<UTC epoch microseconds, 20 digits>#<event_id>`: compared as one string, later events sort higher and events of
    one instant order by event id bytes."""
    if not isinstance(event_ts, dt.datetime) or event_ts.tzinfo is None or event_ts.utcoffset() is None:
        raise ValueError("event time must be a timezone-aware datetime")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("event id required")
    delta = event_ts.astimezone(UTC) - dt.datetime(1970, 1, 1, tzinfo=UTC)
    us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    if us < 0:
        raise ValueError("event time before 1970")
    return f"{us:020d}#{event_id}"


def validate_subscription_args(event_id: str, event_ts: dt.datetime, plan_code: str | None, status: str) -> str:
    """The checks of billing_apply_subscription (event time and id required) plus the status CHECK; returns the
    order key. Shared by every backend."""
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    if plan_code is not None and (not isinstance(plan_code, str) or not plan_code):
        raise ValueError("plan code must be a non-empty string")
    return order_key(event_ts, event_id)


def merge_subscription(cur: dict | None, event_ts: dt.datetime, plan_code: str | None, status: str,
                       period_end: dt.datetime | None, grace: dt.timedelta = GRACE) -> dict:
    """The subscription an event leaves (BillingService._process): plan and period end default to the current ones;
    past_due keeps the grace of an earlier failure, else starts `grace` from the event time. `cur` uses aware
    datetimes (None where unset)."""
    plan = plan_code or (cur["plan_code"] if cur else FREE_PLAN)
    pe = period_end or (cur["current_period_end"] if cur else None)
    grace_until = None
    if status == "past_due":
        carried = cur["grace_until"] if cur and cur["status"] == "past_due" else None
        grace_until = carried or event_ts + grace
    return {"plan_code": plan, "status": status, "current_period_end": pe, "grace_until": grace_until}


def checked_effective(merged: dict, effective_plan: Callable[[dict], str]) -> str:
    eff = effective_plan(dict(merged))
    if eff not in (merged["plan_code"], FREE_PLAN):
        raise ValueError("the effective plan is the subscription's plan or Hatchling")
    return eff


def validate_plan(p: dict) -> dict:
    """One catalog entry, as the plans table's columns and CHECKs constrain it."""
    out = {f: p.get(f) for f in PLAN_FIELDS}
    if not isinstance(out["code"], str) or not out["code"] or "#" in out["code"]:
        raise ValueError("plan code must be a non-empty string without '#'")
    if not isinstance(out["name"], str) or not out["name"]:
        raise ValueError("plan name required")
    for f in ("included_uses", "repo_limit", "seat_limit"):
        v = out[f]
        if v is None and f != "included_uses":
            continue
        if isinstance(v, bool) or not isinstance(v, int):
            raise TypeError(f"{f} must be an int")
        if v < 0:
            raise ValueError(f"{f} must be >= 0")
    if out["overage_mode"] not in OVERAGE_MODES:
        raise ValueError(f"overage_mode must be one of {OVERAGE_MODES}")
    out["price_note"] = out["price_note"] if out["price_note"] is not None else "TBD"
    out["features"] = dict(out["features"] or {})
    return out


def _dt(v: str | None) -> dt.datetime | None:
    return dt.datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None


def _int(v):
    return None if v is None else int(v)


def _plan_view(item: dict) -> dict:
    out = {f: item.get(f) for f in PLAN_FIELDS}
    for f in ("included_uses", "repo_limit", "seat_limit"):
        out[f] = _int(out[f])
    out["v"] = int(item.get("v", 0))
    return out


class ItemPlanRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime]):
        self.items, self.scope, self.clock = items, scope, clock

    def get(self, code: str) -> dict | None:
        check_plan_call(self.scope, "get", code)
        item = self.items.get(keys.plan_key(code))
        return _plan_view(item) if item else None

    def list(self) -> list[dict]:
        """The catalog through GSI1 `PLANS` (eventually consistent: plans change only at deploy), by allowance."""
        check_plan_call(self.scope, "list")
        out, start = [], None
        while True:
            page = self.items.query("billing", PLANS_INDEX, index="GSI1", start=start)
            out += [_plan_view(i) for i in page.items]
            if page.next is None:
                return sorted(out, key=lambda p: (p["included_uses"], p["code"]))
            start = page.next

    def account_plan(self, account_id: str) -> tuple[str, int]:
        """(plan code, version); no item means Hatchling at version 0."""
        aid = str(account_id)
        check_plan_call(self.scope, "account_plan", aid)
        item = self.items.get(keys.account_plan_key(aid))
        return (item["plan_code"], int(item.get("v", 0))) if item else (FREE_PLAN, 0)

    def seed_plans(self, items: Iterable[dict] = tuple(PLANS)) -> int:
        """Write the catalog (deploy, `cli seed-plans`). Idempotent: a plan whose stored values already match is left
        alone (no version bump, so reserves in flight are not cancelled); a changed plan is rewritten with `v + 1`,
        conditioned on the version read. Returns how many plans were written."""
        check_plan_call(self.scope, "seed_plans")
        plans = [validate_plan(p) for p in items]
        written = 0
        for p in plans:
            key = keys.plan_key(p["code"])
            for _ in range(RETRY_BUDGET):
                cur = self.items.get(key)
                if cur is not None and {f: v for f, v in _plan_view(cur).items() if f != "v"} == p:
                    break
                v = int(cur["v"]) if cur and "v" in cur else 0
                item = {**p, "type": "plan", "v": v + 1, "GSI1PK": PLANS_INDEX, "GSI1SK": p["code"]}
                try:
                    self.items.write(Put(key, item, Eq("v", v) if cur and "v" in cur else NotExists("PK")))
                    written += 1
                    break
                except ConditionFailed:
                    continue
        return written


class ItemBillingRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime],
                 retry_budget: int = RETRY_BUDGET, jitter: Callable[[int], float] = full_jitter):
        self.items, self.scope, self.clock = items, scope, clock
        self.retry_budget, self.jitter = retry_budget, jitter

    # customers ---------------------------------------------------------------------------------------------------
    def get_customer(self, account_id: str) -> str | None:
        aid = str(account_id)
        check_billing_call(self.scope, "get_customer", aid)
        item = self.items.get(keys.billing_customer_key(aid))
        return item["provider_customer_id"] if item else None

    def subscription(self, account_id: str) -> dict | None:
        """The person's subscription ({plan_code, status, current_period_end, grace_until}) or None (Entitlements'
        "paying" read: the ledger's own overage condition reads the same item)."""
        aid = str(account_id)
        check_billing_call(self.scope, "subscription", aid)
        return self._sub_view(self.items.get(keys.subscription_key(aid)))

    def put_customer(self, account_id: str, provider: str, provider_customer_id: str) -> None:
        """billing_upsert_customer: one customer per person, replaced on a later call."""
        aid = str(account_id)
        check_billing_call(self.scope, "put_customer", aid, provider)
        if not isinstance(provider_customer_id, str) or not provider_customer_id:
            raise ValueError("provider customer id required")
        self.items.write(Update(keys.billing_customer_key(aid), [
            Set("type", "billing_customer"), Set("account_id", aid), Set("provider", provider),
            Set("provider_customer_id", provider_customer_id), Set("updated_at", iso(self.clock()))]))

    # webhook inbox ----------------------------------------------------------------------------------------------
    def record_event(self, provider: str, event_id: str, payload: dict, received_at: dt.datetime) -> bool:
        """billing_record_event: True when the event is new, or was recorded but never processed (a crash between
        record and process is retried by the provider); False once it is processed."""
        check_billing_call(self.scope, "record_event", provider, event_id)
        key = keys.billing_event_key(provider, event_id)
        try:
            self.items.write(Put(key, {"type": "billing_event", "provider": provider, "event_id": event_id,
                                       "payload": dict(payload), "received_at": iso(received_at)}, NotExists("PK")))
            return True
        except ConditionFailed:
            item = self.items.get(key)
            return item is not None and "processed_at" not in item

    def _mark_op(self, provider: str, event_id: str, at: dt.datetime) -> Update:
        return Update(keys.billing_event_key(provider, event_id),
                      [Set("processed_at", iso(at)), Set("ttl", _epoch(at + INBOX_TTL))],
                      And(Exists("PK"), NotExists("processed_at")))

    def mark_processed(self, provider: str, event_id: str, at: dt.datetime) -> None:
        """billing_mark_event_processed: sets processed_at once; a no-op if already processed or never recorded."""
        check_billing_call(self.scope, "mark_processed", provider, event_id)
        try:
            self.items.write(self._mark_op(provider, event_id, at))
        except ConditionFailed:
            pass

    # subscriptions ------------------------------------------------------------------------------------------------
    @staticmethod
    def _sub_view(item: dict | None) -> dict | None:
        if item is None:
            return None
        return {"plan_code": item["plan_code"], "status": item["status"],
                "current_period_end": _dt(item.get("current_period_end")), "grace_until": _dt(item.get("grace_until"))}

    def apply_subscription(self, account_id: str, provider: str, event_id: str, event_ts: dt.datetime,
                           plan_code: str | None, status: str, period_end: dt.datetime | None,
                           effective_plan: Callable[[dict], str], *, grace: dt.timedelta = GRACE) -> str:
        """Apply one provider event to the person's subscription and plan, and mark it processed: "applied", or
        "stale" (not after the stored event) / "duplicate" (the stored event itself), which change nothing.
        Raises UnknownAccountOrPlan when the person or the plan does not exist (nothing is written)."""
        aid = str(account_id)
        new_key = validate_subscription_args(event_id, event_ts, plan_code, status)
        if period_end is not None and (period_end.tzinfo is None or period_end.utcoffset() is None):
            raise ValueError("period end must be timezone-aware")
        check_billing_call(self.scope, "apply_subscription", aid, provider, event_id)
        sub_key, ap_key = keys.subscription_key(aid), keys.account_plan_key(aid)
        bev_key = keys.billing_event_key(provider, event_id)
        for n in range(self.retry_budget):
            sub, ap, bev = self.items.transact_get([sub_key, ap_key, bev_key])
            now = self.clock()
            if sub is not None and sub.get("order_key", "") >= new_key:  # out of order or replayed: ignored, but processed
                self.mark_processed(provider, event_id, now)
                return "duplicate" if sub.get("last_event_id") == event_id else "stale"
            merged = merge_subscription(self._sub_view(sub), event_ts, plan_code, status, period_end, grace)
            eff = checked_effective(merged, effective_plan)
            ops = [self._sub_update(aid, provider, event_id, event_ts, new_key, merged, sub, now),
                   self._plan_action(ap_key, ap, eff, now),
                   Check(keys.plan_key(merged["plan_code"]), Exists("PK")),
                   Check(keys.account_profile_key(aid), Exists("PK"))]
            if bev is not None and "processed_at" not in bev:
                ops.append(self._mark_op(provider, event_id, now))
            try:
                self.items.transact(ops)
                return "applied"
            except TransactionConflict:
                if self.items.get(keys.plan_key(merged["plan_code"])) is None or \
                        self.items.get(keys.account_profile_key(aid)) is None:
                    raise UnknownAccountOrPlan(f"unknown account or plan {merged['plan_code']!r}") from None
                self._backoff(n)
        raise Busy(1)

    @staticmethod
    def _sub_update(aid: str, provider: str, event_id: str, event_ts: dt.datetime, new_key: str, merged: dict,
                    cur: dict | None, now: dt.datetime) -> Update:
        pe, grace_until = merged["current_period_end"], merged["grace_until"]
        ops = [Set("type", "subscription"), Set("account_id", aid), Set("provider", provider),
               Set("plan_code", merged["plan_code"]), Set("status", merged["status"]), Set("order_key", new_key),
               Set("last_event_id", event_id), Set("provider_event_ts", iso(event_ts)), Set("updated_at", iso(now)),
               Add("v", 1)]
        ops.append(Set("current_period_end", iso(pe)) if pe else Remove("current_period_end"))
        ops.append(Set("grace_until", iso(grace_until)) if grace_until else Remove("grace_until"))
        expires = None
        if merged["status"] == "past_due":
            expires = iso(grace_until)
        elif merged["status"] == "canceled":
            expires = iso(pe) if pe else EPOCH_ISO  # billing_expire: coalesce(current_period_end, now) <= now
        if expires is None:
            ops += [Remove("expires_at"), Remove("GSI1PK"), Remove("GSI1SK")]
        else:
            ops += [Set("expires_at", expires), Set("GSI1PK", f"EXP#{keys.shard(aid, EXPIRY_SHARDS)}"),
                    Set("GSI1SK", expires)]
        version = Eq("v", cur["v"]) if cur is not None else NotExists("PK")
        return Update(keys.subscription_key(aid), ops, And(Or(NotExists("order_key"), Lt("order_key", new_key)),
                                                           version))

    @staticmethod
    def _plan_version(ap: dict | None):
        return Eq("v", ap["v"]) if ap is not None else NotExists("PK")

    def _plan_action(self, key, ap: dict | None, eff: str, now: dt.datetime):
        """billing_set_plan writes only on a change; otherwise the plan read must still hold when the Tx lands (an
        expiry committed in between would otherwise be left in place under a reactivated subscription)."""
        current = ap["plan_code"] if ap is not None else FREE_PLAN
        if eff == current:
            return Check(key, self._plan_version(ap))
        return Update(key, [Set("type", "account_plan"), Set("plan_code", eff), Set("since", iso(now)), Add("v", 1)],
                      self._plan_version(ap))

    def _backoff(self, n: int) -> None:
        time.sleep(self.jitter(n))

    # expiry -----------------------------------------------------------------------------------------------------
    def expire(self, now: dt.datetime, *, on_expired: Callable[[str], None] | None = None) -> int:
        """billing_expire: revert people whose grace (past_due) or paid period (canceled) has run out to Hatchling.
        Returns how many changed; `on_expired(account_id)` is called for each after its transaction commits."""
        check_billing_call(self.scope, "expire")
        if not isinstance(now, dt.datetime) or now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        cutoff, done, n = iso(now), set(), 0
        for s in range(EXPIRY_SHARDS):
            start = None
            while True:
                page = self.items.query("billing", f"EXP#{s}", index="GSI1", sk_le=cutoff, start=start)
                for hit in page.items:
                    aid = hit.get("account_id")
                    if aid in done or not aid:
                        continue
                    done.add(aid)
                    if self._expire_one(aid, now):
                        n += 1
                        if on_expired is not None:
                            on_expired(aid)
                if page.next is None:
                    break
                start = page.next
        return n

    def _expire_one(self, aid: str, now: dt.datetime) -> bool:
        sub_key, ap_key, cutoff = keys.subscription_key(aid), keys.account_plan_key(aid), iso(now)
        for n in range(self.retry_budget):
            sub, ap = self.items.transact_get([sub_key, ap_key])
            if sub is None or sub.get("status") not in LAPSING or not sub.get("expires_at") or sub["expires_at"] > cutoff:
                return False  # not (or no longer) due: a stale index row
            still = And(Eq("order_key", sub["order_key"]), In("status", list(LAPSING)), Le("expires_at", cutoff))
            leave_index = Update(sub_key, [Remove("GSI1PK"), Remove("GSI1SK")], still)
            if ap is None or ap["plan_code"] == FREE_PLAN:  # nothing to revert: just drop the index entry
                try:
                    self.items.write(leave_index)
                except ConditionFailed:
                    pass
                return False
            try:
                self.items.transact([
                    Update(ap_key, [Set("plan_code", FREE_PLAN), Set("since", iso(self.clock())), Add("v", 1)],
                           And(Ne("plan_code", FREE_PLAN), Eq("v", ap["v"]))),
                    leave_index])
                return True
            except TransactionConflict:
                self._backoff(n)  # re-read: a reactivation that committed meanwhile wins
        LOG.warning("plan expiry for %s kept losing races; left for the next sweep", aid)
        return False

    # invoices and usage reports ----------------------------------------------------------------------------------
    def record_invoice(self, account_id: str, invoice: dict) -> None:
        """billing_record_invoice: mirror one invoice; the `INV#` sentinel ties its provider id to one person, and
        another person's invoice id is refused (ScopeViolation) rather than updated."""
        aid = str(account_id)
        inv_id = invoice.get("provider_invoice_id")
        check_billing_call(self.scope, "record_invoice", aid, inv_id)
        amount, currency, status, url = (invoice.get(f) for f in ("amount_minor", "currency", "status", "url"))
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise TypeError("amount_minor must be an int")
        if not isinstance(currency, str) or not currency or not isinstance(status, str) or not status:
            raise ValueError("currency and status required")
        if url is not None and not isinstance(url, str):
            raise ValueError("url must be a string")
        sentinel = keys.invoice_sentinel_key(inv_id)
        for n in range(self.retry_budget):
            try:
                self.items.transact([
                    Put(sentinel, {"type": "invoice_sentinel", "account_id": aid},
                        Or(NotExists("PK"), Eq("account_id", aid))),
                    Update(keys.invoice_key(aid, inv_id), [
                        Set("type", "invoice"), Set("provider_invoice_id", inv_id), Set("amount_minor", amount),
                        Set("currency", currency), Set("status", status), Set("url", url),
                        Set("updated_at", iso(self.clock()))])])
                return
            except TransactionConflict:
                owner = self.items.get(sentinel)
                if owner is not None and owner.get("account_id") != aid:
                    raise ScopeViolation("invoice belongs to another account") from None
                self._backoff(n)
        raise Busy(1)

    def usage_report(self, idempotency_key: str, account_id: str, qty: int) -> bool:
        """billing_usage_report (placeholder provider only): True when the key is new; the first report stands."""
        aid = str(account_id)
        check_billing_call(self.scope, "usage_report", idempotency_key, aid)
        if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0:
            raise ValueError("qty must be a positive int")
        try:
            self.items.write(Put(keys.usage_report_key(idempotency_key),
                                 {"type": "usage_report", "account_id": aid, "qty": qty,
                                  "created_at": iso(self.clock())}, NotExists("PK")))
            return True
        except ConditionFailed:
            return False
