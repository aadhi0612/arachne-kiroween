"""Advisory feed publisher (worker unit `advisory_sync`, every 6 hours): OSV bulk + CISA KEV + EPSS + news -> versioned
shards on S3. The `news` shard (sync/news_feed.py: CISA KEV additions and CISA advisories RSS) is independent: its failure
never blocks the others and vice versa.

Per run: read the previous manifest, fetch every source with If-None-Match (its ETag is kept in the manifest), write
the changed shards under versions/<version>/, copy forward the shards of sources that were unchanged or failed (so a
version directory is self-contained and expiring old versions never removes a shard a live manifest names), and write
manifest.json LAST. A failing source keeps its last good shard, is recorded in the manifest's `status`, and never stops
the others. If no source could be checked at all nothing is written and the unit fails.
Layout and reader: vulndb/feed.py.
"""
from __future__ import annotations

import collections
import csv
import datetime as dt
import gzip
import io
import json
import logging
import zipfile

from ..vulndb import feed as F
from . import feeds, licenses, news_feed, osv_bulk
from .http import get_with_retry
from .runner import DEFAULT_ECOSYSTEMS

log = logging.getLogger("remediation.sync.advisory_feed")
MIN_SECONDS_PER_SOURCE = 45        # do not start another source with less than this left (the Lambda would be killed)
SHRINK_LIMIT = 0.5                 # a new shard under half the previous one is refused as a bad upstream


def _gz(b: bytes) -> bytes:
    return gzip.compress(b, mtime=0)


def _cond(etag) -> dict:
    return {"If-None-Match": etag} if etag else {}


def fetch_osv(http, eco: str, etag, base: str = osv_bulk.BASE):
    """-> None when unchanged (304), else (gz jsonl bytes, count, etag, stats)."""
    r = get_with_retry(http, "GET", f"{base}/{eco}/all.zip", headers=_cond(etag))
    if r.status_code == 304:
        return None
    r.raise_for_status()
    recs, total = [], 0
    stats = {"withdrawn": 0, "rejected": collections.Counter()}
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        for n in zf.namelist():
            if not n.endswith(".json"):
                continue
            total += 1
            vid = n.rsplit("/", 1)[-1][:-5]
            if not licenses.admit(vid):                  # the entry name is the id: refused records are never parsed or held
                stats["rejected"][licenses.refusal_reason(vid)] += 1
                continue
            recs.append(json.loads(zf.read(n)))
    keep, _ = osv_bulk._filter(recs, stats)
    if not keep:
        raise ValueError(f"{eco}: no admitted records in all.zip; refusing to publish an empty shard")
    keep.sort(key=lambda x: x["id"])
    body = "".join(json.dumps(x, separators=(",", ":")) + "\n" for x in keep).encode()
    return _gz(body), len(keep), r.headers.get("etag"), {"fetched": total, "withdrawn": stats["withdrawn"],
                                                            "rejected": sum(stats["rejected"].values())}


def fetch_kev(http, etag, url: str = feeds.KEV_URL):
    r = get_with_retry(http, "GET", url, headers=_cond(etag))
    if r.status_code == 304:
        return None
    r.raise_for_status()
    d = r.json()
    ids = sorted({v["cveID"] for v in d.get("vulnerabilities") or []})
    if not ids:
        raise ValueError("KEV feed has no vulnerabilities; refusing to overwrite")
    return _gz(json.dumps(ids).encode()), len(ids), r.headers.get("etag"), {"catalogVersion": d.get("catalogVersion")}


def fetch_epss(http, etag, url: str = feeds.EPSS_URL):
    r = get_with_retry(http, "GET", url, headers=_cond(etag))
    if r.status_code == 304:
        return None
    r.raise_for_status()
    raw = r.content
    text = gzip.decompress(raw).decode() if raw[:2] == b"\x1f\x8b" else raw.decode()
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#"):
        raise ValueError("unexpected EPSS header")
    rows = list(csv.DictReader(lines[1:]))
    if not rows or "cve" not in rows[0]:
        raise ValueError("EPSS csv missing columns; refusing to overwrite")
    scores = {x["cve"]: round(float(x["epss"]), 5) for x in rows}
    meta = dict(kv.split(":", 1) for kv in lines[0].lstrip("#").split(",") if ":" in kv)
    return _gz(json.dumps(scores, separators=(",", ":")).encode()), len(scores), r.headers.get("etag"), \
        {"score_date": meta.get("score_date")}


def run_feed_sync(objects: F.S3Objects, http, *, ecosystems=None, now: dt.datetime | None = None, time_left=None,
                  osv_base: str = osv_bulk.BASE, kev_url: str = feeds.KEV_URL, epss_url: str = feeds.EPSS_URL,
                  rss_url: str = news_feed.RSS_URL) -> dict:
    """`time_left()` -> seconds the invocation may still run (None = unlimited)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    version = now.strftime("%Y%m%dT%H%M%SZ")
    prev = F.FeedReader(objects).manifest() or {}           # S3 unreadable: raise, nothing half-done
    prev_shards = prev.get("shards") or {}
    shards: dict[str, dict] = {}
    status: dict[str, dict] = {}

    jobs = [(f"osv:{e}", F.osv_key(version, e), lambda et, e=e: fetch_osv(http, e, et, osv_base))
            for e in (ecosystems or DEFAULT_ECOSYSTEMS)]
    def prev_news():
        meta = prev_shards.get("news")
        try:
            return json.loads(gzip.decompress(objects.get(meta["key"]))) if meta else None
        except Exception:       # unreadable previous news: start from nothing, the sync still proceeds
            return None

    jobs += [("kev", F.feed_key(version, "kev"), lambda et: fetch_kev(http, et, kev_url)),
             ("epss", F.feed_key(version, "epss"), lambda et: fetch_epss(http, et, epss_url)),
             ("news", F.feed_key(version, "news"), lambda et: news_feed.fetch_news(http, et, prev_news(), now, kev_url, rss_url))]

    def carry(name: str, key: str):
        """Keep the last good shard in the new version (server-side copy); if the copy fails, point at the old key."""
        old = prev_shards.get(name)
        if not old:
            return
        try:
            objects.copy(old["key"], key)
            shards[name] = {**old, "key": key}
        except Exception as e:
            log.warning("carry-forward copy of %s failed (%s); manifest keeps the previous key", name, e)
            shards[name] = dict(old)

    for name, key, fetch in jobs:
        old = prev_shards.get(name) or {}
        if time_left is not None and time_left() < MIN_SECONDS_PER_SOURCE:
            status[name] = {"status": "skipped", "error": "out of time; last good shard kept"}
            carry(name, key)
            continue
        try:
            got = fetch(old.get("etag"))
            if got is None:
                status[name] = {"status": "unchanged", "error": None}
                carry(name, key)
                if name not in shards:                      # 304 without a shard to point at: cannot happen unless S3 lost it
                    status[name] = {"status": "failed", "error": "unchanged upstream but no previous shard"}
                continue
            body, count, etag, stats = got
            if name != "news" and old.get("count") and count < old["count"] * SHRINK_LIMIT:   # news shrinks legitimately
                raise ValueError(f"{count} records vs {old['count']} before; refusing a shrink of more than half")
            objects.put(key, body, "application/gzip")
            shards[name] = {"key": key, "count": count, "bytes": len(body), "sha256": F.sha256(body), "etag": etag,
                            "updated_at": now.isoformat()}
            status[name] = {"status": "updated", "error": None, "stats": stats}
        except Exception as e:      # keep the last good shard, record it, go on with the next source
            log.warning("advisory source %s failed: %s", name, e)
            status[name] = {"status": "failed", "error": f"{type(e).__name__}: {e}"[:300]}
            carry(name, key)

    checked = [n for n, s in status.items() if s["status"] in ("updated", "unchanged")]
    if not checked:
        raise RuntimeError("advisory sync: no source could be checked; manifest not written ("
                           + "; ".join(f"{n}: {s['error']}" for n, s in status.items())[:400] + ")")
    manifest = {"schema": F.SCHEMA, "version": version, "fetched_at": now.isoformat(),
                "ok": all(s["status"] in ("updated", "unchanged") for s in status.values()),
                "counts": {n[4:]: m["count"] for n, m in shards.items() if n.startswith("osv:")}
                          | {n: m["count"] for n, m in shards.items() if not n.startswith("osv:")},
                "shards": shards, "status": status}
    objects.put(F.MANIFEST_KEY, json.dumps(manifest, indent=1, sort_keys=True).encode(), "application/json")   # LAST
    return {"version": version, "ok": manifest["ok"], "counts": manifest["counts"],
            "failed": sorted(n for n, s in status.items() if s["status"] in ("failed", "skipped")),
            "status": {n: s["status"] for n, s in status.items()}}
