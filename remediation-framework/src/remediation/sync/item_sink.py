"""The sync writer for the advisories table: the sync sources (osv_bulk, ghsa_graphql, ghsa_git) hand it the whole OSV
records they just merged into their JSONL shards, before they advance their high-water mark.

`AdvisorySink(repo)(source, records, removals, bulk=...)` puts each record through the same licence gate as
VulnStore.add, then `repo.put` (a system-bound AdvisoryRepo; rate-limit it by building that repo over
`store.item.advisories.RateLimitedWrites`, default 50 item writes/s). Bulk imports use the record's OSV `modified` as the
ingest time, so the feed spreads over history instead of one day partition (spec 1.4). A record that can never be
stored (bad id or package, licence refused) is skipped and counted, so it cannot pin the mark forever; any other error
(throttling, network) propagates, the source fails and its mark stays put.
"""
from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable

from ..vulndb.models import Advisory
from ..vulndb.store import ALLOWED_LICENSES, DENIED_SOURCES
from . import licenses


def _ingest(rec: dict, bulk: bool, now: dt.datetime) -> dt.datetime:
    if bulk and rec.get("modified"):
        try:
            t = dt.datetime.fromisoformat(str(rec["modified"]).replace("Z", "+00:00"))
            return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            pass
    return now


class AdvisorySink:
    def __init__(self, repo, clock: Callable[[], dt.datetime] | None = None):
        self.repo = repo
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def __call__(self, source: str, records: list[dict], removals=frozenset(), *, bulk: bool = False) -> dict:
        stats = {"written": 0, "unchanged": 0, "skipped": 0, "deleted": 0}
        now = self.clock()
        for rec in records:
            meta = rec.get("_sync") or {}
            lic = (meta["license"], meta.get("attribution", "")) if meta.get("license") else licenses.admit(
                rec.get("id", ""))
            raw = {k: v for k, v in rec.items() if k != "_sync"}
            try:
                if not lic or lic[0] not in ALLOWED_LICENSES or source.lower() in DENIED_SOURCES:
                    raise ValueError("licence refused")
                adv = Advisory.from_osv(raw, source, lic[0], lic[1], "synced")
                wrote = self.repo.put(adv, _ingest(rec, bulk, now), json.dumps(raw, separators=(",", ":")).encode())
            except (ValueError, KeyError):
                stats["skipped"] += 1
                continue
            stats["written" if wrote else "unchanged"] += 1
        for vid in sorted(removals):
            try:
                stats["deleted"] += bool(self.repo.delete(vid))
            except ValueError:
                stats["skipped"] += 1
        return stats
