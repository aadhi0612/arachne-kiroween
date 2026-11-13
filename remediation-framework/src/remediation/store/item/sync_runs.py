"""SyncRunRepo on the ItemStore (system only): one item per run at `SYNC#<source>/<finished_at>#<id>` (spec 1.2), plus
a per-source summary `SYNCSRC/SRC#<source>` holding the latest finish time per status (`last_ok`, `last_failed`), so
`last()` (Service.db_last_sync) and `status()` (Service.data_status) read every source without a scan. The summary only
moves forward: a run recorded late never hides a newer one. The `sync.<status>` audit event stays with the caller
(Service.record_sync_run), as today."""
from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Callable

from remediation.store import keys
from remediation.store.errors import ConditionFailed
from remediation.store.item.accounts import iso
from remediation.store.item.jobs import _parse
from remediation.store.items import ItemStore, Lt, NotExists, Or, Put, Set, Update
from remediation.store.scopes import Scope, check_sync_call

STATUSES = ("ok", "failed")


class ItemSyncRunRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def record(self, source, status, stats, error):
        check_sync_call(self.scope, source)
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        now, rid = iso(self.clock()), str(uuid.uuid4())
        self.items.write(Put(keys.sync_run_key(source, now, rid),
                             {"type": "sync_run", "id": rid, "source": source, "status": status,
                              "stats": json.dumps(stats or {}, default=str), "error": error, "finished_at": now}))
        attr = f"last_{status}"
        try:
            self.items.write(Update(keys.sync_source_key(source), [Set("source", source), Set(attr, now)],
                                    Or(NotExists(attr), Lt(attr, now))))
        except ConditionFailed:
            pass  # a newer run of this status is already summarised

    def _sources(self) -> list[dict]:
        out, start = [], None
        while True:
            page = self.items.query("main", keys.SYNC_SOURCES_PARTITION, sk_prefix="SRC#", start=start)
            out += page.items
            if page.next is None:
                return out
            start = page.next

    def last(self) -> dt.datetime | None:
        check_sync_call(self.scope)
        times = [t for s in self._sources() for t in (s.get("last_ok"), s.get("last_failed")) if t]
        return _parse(max(times)) if times else None

    def status(self, max_hours: float = 48.0) -> dict:
        """Per-source freshness. Stale/failed sync never blocks serving: last good data stays in use."""
        from remediation.sync.state import staleness
        check_sync_call(self.scope)

        def iso_or_none(ts):
            return _parse(ts).isoformat() if ts else None

        src = {s["source"]: {**staleness(iso_or_none(s.get("last_ok")), max_hours),
                             "last_failure": iso_or_none(s.get("last_failed"))} for s in self._sources()}
        return {"configured": bool(src), "stale": (not src) or any(v["stale"] for v in src.values()), "sources": src,
                "max_age_hours": max_hours}
