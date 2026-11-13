"""Audit anchors (spec 2.7): each chain's head hash written hourly to the audit bucket (S3 Object Lock, COMPLIANCE in
production), so a rewrite of the audit table by a DynamoDB admin, consistent enough to pass `verify`, still fails
against the anchor.

Anchor object: `anchors/<chain>/<yyyymmddHH>.json` (UTC hour of `now`) = `{chain, seq, hash, ts}`, system scope.
BlobStore has no list operation, so `verify_with_anchor` finds the latest anchor by probing hour keys backwards from
`now`, at most `lookback_hours` (the anchor job runs hourly; a gap longer than that verifies the chain alone). The
anchor is compared with the entry at the anchored seq, not with the current head: later appends are fine; a changed
entry, or a chain cut below the anchored seq, reports that seq.
"""
from __future__ import annotations

import datetime as dt
import json

from remediation.store.item.accounts import iso

UTC = dt.timezone.utc
DEFAULT_LOOKBACK_HOURS = 48


def anchor_key(chain: str, at: dt.datetime) -> str:
    return f"anchors/{chain}/{at.astimezone(UTC):%Y%m%d%H}.json"


def anchor_heads(audit, blobs, now: dt.datetime) -> int:
    """Anchor every non-empty chain's head; returns how many were written. Idempotent within the hour."""
    n = 0
    for chain in audit.chains():
        seq, h = audit.head(chain)
        if not seq:
            continue
        body = {"chain": chain, "seq": seq, "hash": h, "ts": iso(now)}
        blobs.put(anchor_key(chain, now), json.dumps(body, sort_keys=True).encode(), tenant_id=None)
        n += 1
    return n


def latest_anchor(blobs, chain: str, now: dt.datetime, lookback_hours: int = DEFAULT_LOOKBACK_HOURS) -> dict | None:
    for hours in range(lookback_hours + 1):
        ref = f"s3://{blobs.bucket}/{anchor_key(chain, now - dt.timedelta(hours=hours))}"
        try:
            body = json.loads(blobs.get(ref, tenant_id=None))
        except LookupError:
            continue
        if body.get("chain") != chain:
            raise ValueError(f"anchor {ref} names another chain")
        return body
    return None


def verify_with_anchor(audit, blobs, chain: str, *, now: dt.datetime | None = None,
                       lookback_hours: int = DEFAULT_LOOKBACK_HOURS) -> int:
    """0, or the first broken seq: the chain's own `verify`, then the latest anchor against the entry it names."""
    broken = audit.verify(chain)
    if broken:
        return broken
    anchor = latest_anchor(blobs, chain, now or dt.datetime.now(UTC), lookback_hours)
    if anchor is None:
        return 0
    seq = int(anchor["seq"])
    rows = audit.entries(chain, after=seq - 1, limit=1)
    if not rows or rows[0]["seq"] != seq or rows[0]["hash"] != anchor["hash"]:
        return seq
    return 0
