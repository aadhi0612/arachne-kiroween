"""Repositories written once against the ItemStore port; the in-memory engine and DynamoDB both run them."""
from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable

from remediation.store.factory import Repos
from remediation.store.items import ItemStore
from remediation.store.scopes import Scope


class RecordingAudit:
    """Audit sink until the per-chain AuditLog lands (Task 35): keeps every event in memory, in order. Events carry
    ids, actions and small details only (the repositories never put emails, tokens or secrets in them)."""

    def __init__(self):
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def __call__(self, tenant_id: str | None, actor: str, action: str, resource: str | None = None,
                 detail: dict | None = None) -> None:
        with self._lock:
            self.events.append({"tenant_id": tenant_id, "actor": actor, "action": action, "resource": resource,
                                "detail": dict(detail or {})})


class ItemBackedStore:
    """`Store` over any ItemStore (memory or DynamoDB). `audit(tenant_id, actor, action, resource, detail)` receives
    audit events (default here: a RecordingAudit, exposed as `.audit`; `open_store` passes the durable AuditSink).
    `blobs` (optional BlobStore) takes large job results; it is given to the job queue and the advisory repo
    (system-scope keys under `advisories/` only), not exposed as `Repos.blobs` (that port takes tenant_id per call,
    unscoped). `session_ttl` is the browser session lifetime in seconds; `backoff_base` the job queue's retry backoff
    base in seconds (default queue.BACKOFF_BASE_S)."""

    def __init__(self, items: ItemStore, salt: bytes, *, backend: str = "memory",
                 clock: Callable[[], dt.datetime] | None = None, audit=None, blobs=None,
                 session_ttl: int | None = None, backoff_base: int | None = None):
        from remediation.accounts.sessions import DEFAULT_TTL_SECONDS
        self.items, self.salt, self.backend, self.blobs = items, salt, backend, blobs
        self._queue_kw = {} if backoff_base is None else {"backoff_base": int(backoff_base)}
        self.session_ttl = DEFAULT_TTL_SECONDS if session_ttl is None else session_ttl
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.audit = audit if audit is not None else RecordingAudit()

    def bind(self, scope: Scope) -> Repos:
        from remediation.store.item.accounts import ItemAccountRepo
        from remediation.store.item.advisories import ItemAdvisoryRepo
        from remediation.store.item.approvals import ItemApprovalRepo
        from remediation.store.item.audit import ItemAuditLog
        from remediation.store.item.billing import ItemBillingRepo, ItemPlanRepo
        from remediation.store.item.findings import ItemFindingRepo
        from remediation.store.item.jobs import ItemJobQueue
        from remediation.store.item.ledger import ItemLedger
        from remediation.store.item.pats import ItemPatRepo
        from remediation.store.item.projects import ItemProjectRepo
        from remediation.store.item.ratelimit import ItemRateLimiter
        from remediation.store.item.sessions import ItemSessionRepo
        from remediation.store.item.sync_runs import ItemSyncRunRepo
        from remediation.store.item.tenants import ItemTenantRepo
        from remediation.store.item.webhooks import ItemWebhookDeliveryRepo
        ledger = ItemLedger(self.items, scope, self.salt, self.clock, audit=self.audit)
        return Repos(scope=scope, backend=self.backend,
                     accounts=ItemAccountRepo(self.items, scope, self.salt, self.clock, audit=self.audit),
                     sessions=ItemSessionRepo(self.items, scope, self.clock, self.session_ttl),
                     rate_limits=ItemRateLimiter(self.items, scope, self.clock),
                     ledger=ledger,
                     jobs=ItemJobQueue(self.items, scope, self.clock, self.blobs, ledger=ledger, **self._queue_kw),
                     approvals=ItemApprovalRepo(self.items, scope, self.clock),
                     plans=ItemPlanRepo(self.items, scope, self.clock),
                     billing=ItemBillingRepo(self.items, scope, self.clock),
                     audit=ItemAuditLog(self.items, scope, self.clock),
                     tenants=ItemTenantRepo(self.items, scope, self.clock),
                     projects=ItemProjectRepo(self.items, scope, self.clock),
                     findings=ItemFindingRepo(self.items, scope, self.clock),
                     sync_runs=ItemSyncRunRepo(self.items, scope, self.clock),
                     advisories=ItemAdvisoryRepo(self.items, scope, self.clock, blobs=self.blobs),
                     webhook_deliveries=ItemWebhookDeliveryRepo(self.items, scope, self.clock),
                     pats=ItemPatRepo(self.items, scope, self.clock))
