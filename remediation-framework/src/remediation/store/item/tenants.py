"""TenantRepo on the ItemStore: tenant meta `T#t/META` (spec 1.2), listed through GSI1 `TENANTS` (system only).
A system-created tenant (legacy Database.create_tenant: bootstrap, demo, tests) has no members, so owner_count is 0;
organisations people create go through AccountRepo.create_org / sign_in, which write the same meta shape."""
from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable

from remediation.store import keys
from remediation.store.item.accounts import ItemAccountRepo, iso
from remediation.store.item.jobs import _parse
from remediation.store.items import ItemStore, NotExists, Put
from remediation.store.scopes import Scope, as_id, check_tenant_call


def _out(i: dict) -> dict:
    return {"id": i["GSI1SK"], "name": i["name"], "max_concurrency": int(i["max_concurrency"]),
            "owner_count": int(i.get("owner_count", 0)), "running": int(i.get("running", 0)),
            "created_at": _parse(i.get("created_at"))}


class ItemTenantRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def create_tenant(self, name: str, max_concurrency: int = 2) -> str:
        check_tenant_call(self.scope, "create_tenant")
        if not isinstance(name, str) or not name:
            raise ValueError("name must be a non-empty string")
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
            raise ValueError("max_concurrency must be a positive integer")
        tid = str(uuid.uuid4())
        meta = ItemAccountRepo._meta(tid, name, iso(self.clock()))
        meta.update(owner_count=0, max_concurrency=max_concurrency)
        self.items.write(Put(keys.tenant_meta_key(tid), meta, NotExists("PK")))
        return tid

    def list_tenants(self) -> list[dict]:
        check_tenant_call(self.scope, "list_tenants")
        out, start = [], None
        while True:
            page = self.items.query("main", keys.TENANTS_INDEX_PK, index="GSI1", start=start)
            out += [_out(i) for i in page.items]
            if page.next is None:
                return out
            start = page.next

    def meta(self, tenant_id) -> dict | None:
        t = as_id(tenant_id)
        check_tenant_call(self.scope, "meta", t)
        i = self.items.get(keys.tenant_meta_key(t))
        return None if i is None else _out(i)
