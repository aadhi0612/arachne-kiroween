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


def _ok() -> Decision:
    return Decision(True, "ok", {})


class Entitlements:
    def __init__(self, db, ledger, store):
        self.db, self.ledger, self.store = db, ledger, store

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
            # metered plans are still blocked at the allowance until payments exist (billing task changes this)
            code = "payments_not_enabled" if plan["overage_mode"] == "metered" else "quota_exhausted"
            return Decision(False, code, {"resets_at": status.resets_at, "options": list(_QUOTA_OPTIONS)})
        if action == "set_mode_auto":
            if plan["features"].get("auto_safe") is True:
                return _ok()
            return Decision(False, "feature_locked", {"feature": "auto_safe", "plan": plan["code"]})
        if action == "connect_repo":
            used = self._count_owned(aid, "SELECT count(*) FROM projects")
            return self._limit(used, plan["repo_limit"], "repo_limit", plan["code"])
        used = self._count_owned(aid, "SELECT count(*) FROM memberships WHERE role <> 'owner'")  # invite_member
        return self._limit(used, plan["seat_limit"], "seat_limit", plan["code"])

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

    def _count_owned(self, aid: str, sql: str) -> int:
        """Run a tenant-scoped count in every organisation this person owns and sum the results."""
        with self.db.account(aid) as c:
            tenants = [str(r[0]) for r in c.execute(
                text("SELECT tenant_id FROM memberships WHERE account_id = :a AND role = 'owner'"), {"a": aid})]
        total = 0
        for t in tenants:
            with self.db.tenant(t) as c:
                total += c.execute(text(sql)).scalar()
        return total
