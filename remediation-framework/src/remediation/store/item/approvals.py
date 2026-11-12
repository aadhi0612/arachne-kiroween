"""ApprovalRepo on the ItemStore: one item per (job, kind) at `T#t/APPR#j#<kind>` (the key itself replaces
UNIQUE (job_id, kind)); status pending -> approved | rejected, and approved -> pending again on reopen. Inserting
ConditionChecks the job item in the same tenant (the composite foreign key it replaces), so an approval always binds to
a job of its tenant; the job item carries the reservation's email key for the settle a decision leads to."""
from __future__ import annotations

import datetime as dt
from collections.abc import Callable

from remediation.store import keys
from remediation.store.errors import ConditionFailed, TransactionConflict
from remediation.store.item.accounts import iso
from remediation.store.item.jobs import _failed, _parse, retrying
from remediation.store.item.ledger import tx_token
from remediation.store.items import Check, Eq, Exists, ItemStore, NotExists, Put, Remove, Set, Update
from remediation.store.scopes import Scope, check_approval_call

KINDS = ("major_bump", "open_pr")
DECISIONS = ("approved", "rejected")


def _out(i: dict) -> dict:
    return {"tenant_id": i["tenant_id"], "job_id": i["job_id"], "kind": i["kind"], "status": i["status"],
            "requested_by": i.get("requested_by"), "decided_by": i.get("decided_by"),
            "decided_at": _parse(i.get("decided_at")), "note": i.get("note"), "created_at": _parse(i["created_at"])}


class ItemApprovalRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    @staticmethod
    def _kind(kind) -> str:
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")
        return kind

    def insert(self, tenant_id, job_id, kind, requested_by) -> bool:
        """A pending approval of the job; False when one of that kind exists already. LookupError when the job is
        not this tenant's."""
        t, j = str(tenant_id), str(job_id)
        check_approval_call(self.scope, t, j)
        kind = self._kind(kind)
        item = {"type": "approval", "tenant_id": t, "job_id": j, "kind": kind, "status": "pending",
                "requested_by": requested_by, "created_at": iso(self.clock())}

        def attempt(n: int) -> bool:
            try:
                self.items.transact([Put(keys.approval_key(t, j, kind), item, NotExists("PK")),
                                     Check(keys.job_key(t, j), Exists("PK"))], tx_token(j, f"approval:{kind}", n))
            except TransactionConflict as e:
                if _failed(e, 1):
                    raise LookupError("job not found") from None
                if _failed(e, 0):
                    return False
                raise  # contended (not a condition): jittered retry, then Busy
            return True

        return bool(retrying(attempt))

    def _update(self, t: str, j: str, kind: str, ops: list, cond) -> bool:
        try:
            self.items.write(Update(keys.approval_key(t, j, kind), ops, cond))
        except ConditionFailed:
            return False
        return True

    def decide(self, tenant_id, job_id, kind, status, actor, note) -> bool:
        """pending -> approved / rejected; False when there is no pending approval of that kind."""
        t, j = str(tenant_id), str(job_id)
        check_approval_call(self.scope, t, j)
        if status not in DECISIONS:
            raise ValueError(f"status must be one of {DECISIONS}")
        return self._update(t, j, self._kind(kind), [Set("status", status), Set("decided_by", actor),
                                                      Set("decided_at", iso(self.clock())), Set("note", note)],
                            Eq("status", "pending"))

    def reopen(self, tenant_id, job_id, kind) -> bool:
        """approved -> pending (a re-run that was refused can be decided again)."""
        t, j = str(tenant_id), str(job_id)
        check_approval_call(self.scope, t, j)
        return self._update(t, j, self._kind(kind), [Set("status", "pending"), Remove("decided_by"),
                                                      Remove("decided_at")], Eq("status", "approved"))

    def list(self, tenant_id, status) -> list[dict]:
        """The tenant's approvals in `status`, newest first (base-table query, filtered here)."""
        t = str(tenant_id)
        check_approval_call(self.scope, t)
        out, start = [], None
        while True:
            page = self.items.query("main", keys.tenant_partition(t), sk_prefix="APPR#", start=start)
            out += [_out(i) for i in page.items if i.get("status") == status]
            if page.next is None:
                break
            start = page.next
        return sorted(out, key=lambda a: a["created_at"], reverse=True)

    def get(self, tenant_id, job_id, kind) -> dict | None:
        t, j = str(tenant_id), str(job_id)
        check_approval_call(self.scope, t, j)
        item = self.items.get(keys.approval_key(t, j, self._kind(kind)))
        return _out(item) if item else None
