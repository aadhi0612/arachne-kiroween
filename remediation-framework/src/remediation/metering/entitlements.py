"""Single choke point for "may this person do X": used by the API, MCP and worker.

Everything is per person: the plan belongs to the account, so creating more organisations never raises a limit.
Quota is checked at submit (the reservation); open_pr does not re-check it.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from sqlalchemy import text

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


class Entitlements:
    def __init__(self, db, ledger, store, payments_enabled: bool = False):
        self.db, self.ledger, self.store = db, ledger, store
        self.payments_enabled = payments_enabled      # a billing provider is configured (bootstrap sets it)

    def can(self, account_id: str, action: str, *, tenant_id: str | None = None, now=None) -> Decision:
        if action not in ACTIONS:
            raise ValueError(f"unknown action: {action}")
        aid = str(account_id)
        if tenant_id is not None:
            if not self._is_member(aid, tenant_id):
                return Decision(False, "not_a_member", {"tenant_id": str(tenant_id)})
            if self.store.is_frozen(str(tenant_id)):
                return Decision(False, "org_frozen", {"tenant_id": str(tenant_id)})
        if action == "open_pr":
            return _ok()
        status = self.ledger.status(aid, now)
        plan = self._plan(aid, status.plan)
        if action == "submit_job":
            if status.remaining > 0:
                return _ok()
            # past the allowance: a metered plan with an active subscription keeps going (the use is recorded as an
            # overage and reported to the provider); blocked and prepaid plans, and lapsed or past_due subscriptions,
            # stop at the allowance. Metered with no provider configured says so explicitly.
            if plan["overage_mode"] == "metered":
                if not self.payments_enabled:
                    return Decision(False, "payments_not_enabled", {"resets_at": status.resets_at, "options": list(_QUOTA_OPTIONS)})
                if self._paying(aid, plan["code"]):
                    return Decision(True, "ok", {"overage": True})
            return Decision(False, "quota_exhausted", {"resets_at": status.resets_at, "options": list(_QUOTA_OPTIONS)})
        if action == "set_mode_auto":
            if plan["features"].get("auto_safe") is True:
                return _ok()
            return Decision(False, "feature_locked", {"feature": "auto_safe", "plan": plan["code"]})
        if action == "connect_repo":
            used = self._count_owned(aid, "SELECT count(*) FROM projects")
            return self._limit(used, plan["repo_limit"], "repo_limit", plan["code"])
        if action == "invite_member":
            return self._limit(self._seats(aid), plan["seat_limit"], "seat_limit", plan["code"])
        raise ValueError(f"unhandled action: {action}")

    def _paying(self, aid: str, plan_code: str) -> bool:
        with self.db.account(aid) as c:
            return c.execute(text("SELECT 1 FROM subscriptions WHERE plan_code = :p AND status IN ('active', 'trialing')"),
                             {"p": plan_code}).first() is not None

    @staticmethod
    def _limit(used: int, limit, code: str, plan: str) -> Decision:
        if limit is not None and used >= limit:
            return Decision(False, code, {"limit": limit, "used": used, "plan": plan, "options": ["upgrade"]})
        return _ok()

    def _is_member(self, aid: str, tenant_id: str) -> bool:
        with self.db.account(aid) as c:
            return c.execute(text("SELECT 1 FROM memberships WHERE account_id = :a AND tenant_id = :t"),
                             {"a": aid, "t": str(tenant_id)}).first() is not None

    def _plan(self, aid: str, code: str) -> dict:
        with self.db.account(aid) as c:
            r = c.execute(text("SELECT code, repo_limit, seat_limit, overage_mode, features FROM plans WHERE code = :c"),
                          {"c": code}).mappings().one()
        return dict(r)

    def _seats(self, aid: str) -> int:
        """Seats across every org this person owns: distinct live members (owners included) plus distinct live invites
        whose email is not already a counted member. Sets are unioned in Python so cross-org duplicates count once."""
        members: set[str] = set()
        member_emails: set[str] = set()
        invited: set[str] = set()
        for t in self._owned_tenants(aid):
            with self.db.tenant(t) as c:
                for r in c.execute(text("SELECT account_id, email_exact FROM seat_emails(CAST(:t AS uuid))"), {"t": t}):
                    members.add(str(r[0]))
                    member_emails.add(r[1])
                invited.update(r[0] for r in c.execute(text(
                    "SELECT email_exact FROM invitations WHERE accepted_at IS NULL AND expires_at > now()")))
        return len(members) + len(invited - member_emails)

    def _owned_tenants(self, aid: str) -> list[str]:
        with self.db.account(aid) as c:
            return [str(r[0]) for r in c.execute(
                text("SELECT tenant_id FROM memberships WHERE account_id = :a AND role = 'owner'"), {"a": aid})]

    def _count_owned(self, aid: str, sql: str) -> int:
        """Run a tenant-scoped count in every organisation this person owns and sum the results."""
        total = 0
        for t in self._owned_tenants(aid):
            with self.db.tenant(t) as c:
                total += c.execute(text(sql)).scalar()
        return total
