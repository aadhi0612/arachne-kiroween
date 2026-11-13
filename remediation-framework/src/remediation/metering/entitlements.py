"""Single choke point for "may this person do X": used by the API, MCP and worker.

Everything is per person: the plan belongs to the account, so creating more organisations never raises a limit.
Quota is checked at submit (the reservation); open_pr does not re-check it.
"""
from __future__ import annotations
from dataclasses import dataclass, field

from ..store.scopes import PersonScope, TenantScope

ACTIONS = ("connect_repo", "submit_job", "open_pr", "set_mode_auto", "invite_member")
_QUOTA_OPTIONS = ["upgrade", "request_more", "wait"]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    detail: dict = field(default_factory=dict)


QUOTA_CODES = frozenset({"quota_exhausted", "payments_not_enabled"})


class Denied(PermissionError):
    """An entitlement refusal carrying the Decision (code + detail) so every surface can explain it."""

    def __init__(self, decision: Decision):
        super().__init__(decision.code)
        self.decision = decision

    @staticmethod
    def of(decision: Decision) -> "Denied":
        return QuotaExceeded(decision) if decision.code in QUOTA_CODES else Denied(decision)


class QuotaExceeded(Denied):
    """The person's allowance is used up (or overage is not payable yet): HTTP 402 with the ways forward."""


def refusal_body(d: Decision) -> tuple[dict, int]:
    """The public body and HTTP status of a refusal: one shape for the web API (402/403) and MCP tool errors.
    Quota refusals carry resets_at + options; limits keep their numbers; ids (tenant_id) stay out of the body."""
    if d.code in QUOTA_CODES:
        resets = d.detail.get("resets_at")
        return {"error": d.code, "resets_at": resets.isoformat() if resets else None,
                "options": list(d.detail.get("options", _QUOTA_OPTIONS))}, 402
    return {"error": d.code, **{k: d.detail[k] for k in ("limit", "used", "plan", "feature", "options") if k in d.detail}}, 403


def quota_decision(resets_at) -> Decision:
    return Decision(False, "quota_exhausted", {"resets_at": resets_at, "options": list(_QUOTA_OPTIONS)})


def _ok() -> Decision:
    return Decision(True, "ok", {})


PAYING = ("active", "trialing")  # subscription states that may run past the allowance (as the ledger's overage rule)


class Entitlements:
    """`Entitlements(store)`: every read goes through a storage port, each bound to the narrowest scope that may make
    it: the person's own (PersonScope) for membership, plan, usage, subscription, repo and seat counts; the tenant's
    (TenantScope naming the person) for the freeze check, and only after membership is confirmed. Storage errors
    (Busy, ScopeViolation) propagate to the caller unchanged: a contended ledger is never reported as
    quota_exhausted."""

    def __init__(self, store, payments_enabled: bool = False):
        self.store = store
        self.payments_enabled = payments_enabled      # a billing provider is configured (bootstrap sets it)

    def can(self, account_id: str, action: str, *, tenant_id: str | None = None, now=None) -> Decision:
        if action not in ACTIONS:
            raise ValueError(f"unknown action: {action}")
        aid = str(account_id)
        mine = self.store.bind(PersonScope(aid))
        if tenant_id is not None:
            tid = str(tenant_id)
            if not mine.accounts.is_member(aid, tid):
                return Decision(False, "not_a_member", {"tenant_id": tid})
            if self.store.bind(TenantScope(tid, aid)).accounts.is_frozen(tid):
                return Decision(False, "org_frozen", {"tenant_id": tid})
        if action == "open_pr":
            return _ok()
        status = mine.ledger.status(aid, now)
        plan = mine.plans.get(status.plan)
        if plan is None:
            raise LookupError(f"plan {status.plan!r} is not in the catalog")
        if action == "submit_job":
            if status.remaining > 0:
                return _ok()
            # past the allowance: a metered plan with an active subscription keeps going (the use is recorded as an
            # overage and reported to the provider); blocked and prepaid plans, and lapsed or past_due subscriptions,
            # stop at the allowance. Metered with no provider configured says so explicitly.
            if plan["overage_mode"] == "metered":
                if not self.payments_enabled:
                    return Decision(False, "payments_not_enabled", {"resets_at": status.resets_at, "options": list(_QUOTA_OPTIONS)})
                if self._paying(mine, aid, plan["code"]):
                    return Decision(True, "ok", {"overage": True})
            return Decision(False, "quota_exhausted", {"resets_at": status.resets_at, "options": list(_QUOTA_OPTIONS)})
        if action == "set_mode_auto":
            if (plan.get("features") or {}).get("auto_safe") is True:
                return _ok()
            return Decision(False, "feature_locked", {"feature": "auto_safe", "plan": plan["code"]})
        if action == "connect_repo":
            return self._limit(mine.accounts.count_owned(aid), plan["repo_limit"], "repo_limit", plan["code"])
        if action == "invite_member":
            return self._limit(mine.accounts.seats(aid), plan["seat_limit"], "seat_limit", plan["code"])
        raise ValueError(f"unhandled action: {action}")

    def is_frozen(self, tenant_id: str) -> bool:
        """The freeze check for a write that carries no person (a bearer token without an account claim): bound to
        that tenant's own scope."""
        tid = str(tenant_id)
        return self.store.bind(TenantScope(tid)).accounts.is_frozen(tid)

    @staticmethod
    def _paying(repos, aid: str, plan_code: str) -> bool:
        """An active/trialing subscription on this same plan (the ledger's overage condition reads the same item)."""
        sub = repos.billing.subscription(aid)
        return sub is not None and sub["status"] in PAYING and sub["plan_code"] == plan_code

    @staticmethod
    def _limit(used: int, limit, code: str, plan: str) -> Decision:
        if limit is not None and used >= limit:
            return Decision(False, code, {"limit": limit, "used": used, "plan": plan, "options": ["upgrade"]})
        return _ok()
