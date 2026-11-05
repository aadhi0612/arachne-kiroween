"""KEV (CISA JSON) and EPSS (FIRST daily CSV) refresh. Conditional requests + stored marks => unchanged feeds cost one 304."""
from __future__ import annotations
import csv, gzip, io, os, tempfile
from pathlib import Path
from .http import get_with_retry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def _atomic_write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", newline="") as f: f.write(text)
    os.replace(tmp, path)


def _cond_headers(state, key):
    h = {}
    if state.get(key, "etag"): h["If-None-Match"] = state.get(key, "etag")
    elif state.get(key, "last_modified"): h["If-Modified-Since"] = state.get(key, "last_modified")
    return h


def sync_kev(http, state, out_csv: Path, url=KEV_URL) -> dict:
    r = get_with_retry(http, "GET", url, headers=_cond_headers(state, "kev"))
    if r.status_code == 304: return {"status": "not_modified"}
    r.raise_for_status()
    d = r.json()
    if "vulnerabilities" not in d or not d["vulnerabilities"]: raise ValueError("KEV feed has no vulnerabilities; refusing to overwrite")
    if state.get("kev", "catalogVersion") == d.get("catalogVersion"): return {"status": "same_version"}
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["cveID", "vendorProject", "product", "dateAdded", "dueDate", "knownRansomwareCampaignUse"])
    for v in d["vulnerabilities"]:
        w.writerow([v["cveID"], v.get("vendorProject", ""), v.get("product", ""), v.get("dateAdded", ""), v.get("dueDate", ""), v.get("knownRansomwareCampaignUse", "")])
    _atomic_write(out_csv, buf.getvalue())
    state.set("kev", "catalogVersion", d.get("catalogVersion")); state.set("kev", "etag", r.headers.get("etag"))
    state.set("kev", "last_modified", r.headers.get("last-modified"))
    return {"status": "updated", "rows": len(d["vulnerabilities"]), "catalogVersion": d.get("catalogVersion")}


def sync_epss(http, state, out_csv: Path, url=EPSS_URL, only_cves: set[str] | None = None) -> dict:
    r = get_with_retry(http, "GET", url, headers=_cond_headers(state, "epss"))
    if r.status_code == 304: return {"status": "not_modified"}
    r.raise_for_status()
    raw = r.content
    text = gzip.decompress(raw).decode() if raw[:2] == b"\x1f\x8b" else raw.decode()
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#"): raise ValueError("unexpected EPSS header")
    meta = dict(kv.split(":", 1) for kv in lines[0].lstrip("#").split(",") if ":" in kv)
    score_date = meta.get("score_date")
    if score_date and state.get("epss", "score_date") == score_date: return {"status": "same_score_date"}
    rows = list(csv.DictReader(lines[1:]))
    if not rows or "cve" not in rows[0]: raise ValueError("EPSS csv missing columns; refusing to overwrite")
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(["cve", "epss", "percentile", "model_date"]); n = 0
    for row in rows:
        if only_cves is not None and row["cve"] not in only_cves: continue
        w.writerow([row["cve"], row["epss"], row["percentile"], score_date or ""]); n += 1
    _atomic_write(out_csv, buf.getvalue())
    state.set("epss", "score_date", score_date); state.set("epss", "etag", r.headers.get("etag"))
    return {"status": "updated", "rows": n, "score_date": score_date, "filtered": only_cves is not None}
