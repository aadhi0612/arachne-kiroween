"""Incremental bulk sync from the OSV GCS bucket (gs://osv-vulnerabilities, served over HTTPS).

Layout (verified against the live bucket): <Ecosystem>/modified_id.csv  lines "<RFC3339 modified>,<ID>" newest first;
<Ecosystem>/all.zip; <Ecosystem>/<ID>.json. High-water mark = newest `modified` seen, stored per ecosystem and advanced
only after the shard merge succeeded. No mark -> full all.zip bootstrap. Licence filter applied to every record.
"""
from __future__ import annotations
import io, json, zipfile, collections
from concurrent.futures import ThreadPoolExecutor
from . import licenses, shards
from .http import get_with_retry

BASE = "https://osv-vulnerabilities.storage.googleapis.com"


def parse_modified_csv(text: str) -> list[tuple[str, str]]:
    rows = []
    for line in text.splitlines():
        if "," in line:
            ts, vid = line.split(",", 1); rows.append((ts.strip(), vid.strip()))
    return rows


def _filter(records: list[dict], stats):
    keep, removals = [], set()
    for r in records:
        if not licenses.admit(r.get("id", "")):
            stats["rejected"][licenses.refusal_reason(r.get("id", ""))] += 1; continue
        if r.get("withdrawn"): removals.add(r["id"]); stats["withdrawn"] += 1; continue
        r["_sync"] = {"source": "osv-bulk", "license": licenses.admit(r["id"])[0], "attribution": licenses.admit(r["id"])[1]}
        keep.append(r)
    return keep, removals


def sync_ecosystem(http, ecosystem: str, data_dir, state, base: str = BASE, workers: int = 8, max_incremental: int = 20000,
                   sink=None) -> dict:
    """`sink` (optional, sync.item_sink.AdvisorySink): also writes the admitted records to the advisories table, before
    the mark advances."""
    stats = {"mode": None, "fetched": 0, "admitted": 0, "withdrawn": 0, "rejected": collections.Counter()}
    r = get_with_retry(http, "GET", f"{base}/{ecosystem}/modified_id.csv"); r.raise_for_status()
    rows = parse_modified_csv(r.text)
    if not rows: stats["mode"] = "empty"; return {**stats, "rejected": dict(stats["rejected"])}
    newest = rows[0][0]                       # captured BEFORE downloading so records modified mid-run are re-fetched next time
    hwm = state.get("osv-bulk", ecosystem, "hwm")
    if hwm is None:
        stats["mode"] = "full"
        z = get_with_retry(http, "GET", f"{base}/{ecosystem}/all.zip"); z.raise_for_status()
        recs = []
        with zipfile.ZipFile(io.BytesIO(z.content)) as zf:
            for n in zf.namelist():
                if n.endswith(".json"): recs.append(json.loads(zf.read(n)))
    else:
        stats["mode"] = "incremental"
        ids = [vid for ts, vid in rows if ts > hwm]
        if len(ids) > max_incremental: raise RuntimeError(f"{len(ids)} changed records exceeds max_incremental; run a full resync")
        def fetch(vid):
            x = get_with_retry(http, "GET", f"{base}/{ecosystem}/{vid}.json"); x.raise_for_status(); return x.json()
        with ThreadPoolExecutor(workers) as ex: recs = list(ex.map(fetch, ids))
    stats["fetched"] = len(recs)
    keep, removals = _filter(recs, stats)
    stats["admitted"] = len(keep)
    if keep or removals: shards.merge(data_dir, "osv-bulk", ecosystem, keep, removals)
    if sink and (keep or removals): stats["items"] = sink("osv-bulk", keep, removals, bulk=stats["mode"] == "full")
    state.set("osv-bulk", ecosystem, "hwm", newest)           # only after durable merge
    return {**stats, "rejected": dict(stats["rejected"])}
