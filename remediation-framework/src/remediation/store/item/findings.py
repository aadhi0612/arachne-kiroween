"""FindingRepo on the ItemStore: `T#t/FIND#p#<pkg>#<ver>#<advisory>` (replaces UNIQUE (project_id, package, version,
advisory)), indexed on GSI2 `T#t#FIND` / `<severity rank>#<first_seen>` so a tenant's findings list most severe first.
A first upsert ConditionChecks the project (the foreign key findings(tenant, project) -> projects); upserting an
existing finding updates `kev` and `epss` only, as today's ON CONFLICT DO UPDATE. `upsert_inventory` writes the
dependency inventory `T#t/DEP#p#<eco>#<name>`, indexed on GSI1 `DEP#<eco>#<name>` / `T#t#p` for the cross-tenant
advisory fan-out (Task 37; that index is system only). List cursors are opaque, and a cursor that does not belong to
the bound tenant's index is refused."""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
import uuid
from collections.abc import Callable
from decimal import Decimal

from remediation.store import keys
from remediation.store.errors import ScopeViolation, TransactionConflict
from remediation.store.item.accounts import iso
from remediation.store.item.jobs import _failed, _parse, retrying
from remediation.store.items import Check, Exists, ItemStore, NotExists, Put, Set, Update
from remediation.store.scopes import Scope, as_id, check_tenant_data_call
from remediation.vulndb.models import package_key

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
MAX_LIST = 1000


def severity_rank(label) -> int:
    rank = SEVERITY_RANK.get(str(label or "UNKNOWN").upper())
    if rank is None:
        raise ValueError(f"severity must be one of {sorted(SEVERITY_RANK)}")
    return rank


def _out(i: dict) -> dict:
    return {"id": i["finding_id"], "tenant_id": i["tenant_id"], "project_id": i["project_id"], "package": i["package"],
            "version": i["version"], "advisory": i["advisory"], "fix_state": i["fix_state"],
            "fixed_versions": json.loads(i["fixed_versions"]), "kev": bool(i["kev"]), "epss": float(i["epss"]),
            "summary": i.get("summary"), "severity": i["severity"], "status": i["status"],
            "created_at": _parse(i["created_at"])}


def _epss(v) -> Decimal:
    return Decimal(str(float(v or 0)))


class ItemFindingRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def upsert(self, tenant_id, project_id, finding: dict) -> None:
        t, p = as_id(tenant_id), as_id(project_id)
        pkg, ver, adv = finding.get("package"), finding.get("version"), finding.get("advisory")
        check_tenant_data_call(self.scope, t, p, pkg, ver, adv)
        key = keys.finding_key(t, p, pkg, ver, adv)
        kev, epss = bool(finding.get("kev", False)), _epss(finding.get("epss"))

        def attempt(n: int) -> None:
            if self.items.get(key) is not None:
                self.items.write(Update(key, [Set("kev", kev), Set("epss", epss)], Exists("PK")))
                return
            now, sev = iso(self.clock()), str(finding.get("severity") or "UNKNOWN").upper()
            sev = sev if sev in SEVERITY_RANK else "UNKNOWN"
            item = {"type": "finding", "finding_id": str(uuid.uuid4()), "tenant_id": t, "project_id": p,
                    "package": pkg, "version": ver, "advisory": adv, "fix_state": finding["fix_state"],
                    "fixed_versions": json.dumps(list(finding.get("fixed_versions") or [])), "kev": kev, "epss": epss,
                    "summary": finding.get("summary"), "severity": sev, "status": "open", "created_at": now,
                    "GSI2PK": keys.findings_index_pk(t), "GSI2SK": f"{severity_rank(sev)}#{now}"}
            try:
                self.items.transact([Check(keys.project_key(t, p), Exists("PK")), Put(key, item, NotExists("PK"))])
            except TransactionConflict as e:
                if _failed(e, 0):
                    raise LookupError("project not found") from None
                raise  # inserted meanwhile: re-read and update instead

        retrying(attempt)

    def upsert_inventory(self, tenant_id, project_id, eco, name, version) -> None:
        """Ecosystem and name are stored normalised exactly as the advisory sync writer keys packages
        (vulndb.models.package_key), so the advisory fan-out (`DEP#<eco>#<name>`) finds every spelling."""
        t, p = as_id(tenant_id), as_id(project_id)
        if isinstance(eco, str) and isinstance(name, str):
            eco, name = package_key(eco, name)
        check_tenant_data_call(self.scope, t, p, eco, name)  # version is an attribute, not a key part
        try:
            self.items.transact([
                Check(keys.project_key(t, p), Exists("PK")),
                Put(keys.dependency_key(t, p, eco, name),
                    {"type": "dependency", "tenant_id": t, "project_id": p, "ecosystem": eco, "name": name,
                     "version": version, "updated_at": iso(self.clock()),
                     "GSI1PK": keys.dependency_index_pk(eco, name), "GSI1SK": f"{keys.tenant_partition(t)}#{p}"}),
            ])
        except TransactionConflict as e:
            if _failed(e, 0):
                raise LookupError("project not found") from None
            raise

    def list(self, tenant_id, project_id=None, severity_min=None, limit=100, cursor=None):
        """(findings most severe first, newest first within a severity; next cursor or None). GSI2 is eventually
        consistent: a finding just upserted may show up a moment later."""
        t = as_id(tenant_id)
        check_tenant_data_call(self.scope, t, *([] if project_id is None else [as_id(project_id)]))
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIST:
            raise ValueError(f"limit must be 1..{MAX_LIST}")
        pk = keys.findings_index_pk(t)
        between = None if severity_min is None else (f"{severity_rank(severity_min)}#", "9")
        start = self._decode(cursor, t) if cursor else None
        out: list[dict] = []
        while True:
            page = self.items.query("main", pk, index="GSI2", sk_between=between, forward=False,
                                    limit=limit - len(out), start=start)
            out += [_out(i) for i in page.items if project_id is None or i["project_id"] == as_id(project_id)]
            if page.next is None:
                return out, None
            if len(out) >= limit:
                return out, self._encode(page.next)
            start = page.next

    @staticmethod
    def _encode(start: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(start, sort_keys=True).encode()).decode()

    @staticmethod
    def _decode(cursor, t: str) -> dict:
        """A cursor is only ever a start key inside this tenant's findings index; anything else is refused."""
        try:
            start = json.loads(base64.urlsafe_b64decode(str(cursor).encode()))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            raise ScopeViolation("outside the bound scope") from None
        if (not isinstance(start, dict) or set(start) != {"PK", "SK", "GSI2PK", "GSI2SK"}
                or not all(isinstance(v, str) for v in start.values())
                or start["GSI2PK"] != keys.findings_index_pk(t) or start["PK"] != keys.tenant_partition(t)
                or not start["SK"].startswith("FIND#")):
            raise ScopeViolation("outside the bound scope")
        return start
