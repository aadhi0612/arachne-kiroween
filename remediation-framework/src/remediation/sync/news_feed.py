"""Security news for the landing page: CISA Known Exploited Vulnerabilities (recent additions, vendors) + the CISA
advisories RSS. Both are US-government public-domain works; only headline-level facts are kept (no descriptions).

`fetch_news` is one source of the advisory sync (shard `news.json.gz`). Each upstream is fetched with If-None-Match; if
one of the two fails or is unchanged, its part is taken from the previous shard, so one upstream never blanks the other.
Everything stored or served passes the allowlists below: fixed fields, length caps, https://www.cisa.gov/ links only.
"""
from __future__ import annotations

import collections
import datetime as dt
import email.utils
import gzip
import json
import re
from urllib.parse import urlparse

from defusedxml import ElementTree as DET
from defusedxml.common import DefusedXmlException

from .feeds import KEV_URL
from .http import get_with_retry

RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
MAX_KEV_BYTES = 8_000_000
MAX_RSS_BYTES = 2_000_000
KEV_KEEP, KEV_WINDOW_DAYS = 40, 60
VENDOR_DAYS, VENDOR_KEEP = 30, 12
ADV_KEEP = 20
NAME_MAX, TITLE_MAX = 120, 200
PAGE_KEV, PAGE_VENDORS, PAGE_ADV = 12, 12, 8
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def clean(v, limit: int) -> str:
    s = re.sub(r"\s+", " ", _CTRL.sub(" ", v if isinstance(v, str) else "")).strip()
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def cisa_link(v) -> str | None:
    if not isinstance(v, str) or len(v) > 300 or _CTRL.search(v):
        return None
    try:
        u = urlparse(v)
        ok = (u.scheme == "https" and u.hostname == "www.cisa.gov" and u.username is None and u.password is None
              and u.port is None)
    except ValueError:
        return None
    return v if ok and v.startswith("https://www.cisa.gov/") else None


def _date(v) -> str | None:
    if not (isinstance(v, str) and _DATE.match(v)):
        return None
    try:
        dt.date.fromisoformat(v)
    except ValueError:
        return None
    return v


def parse_kev(doc, now: dt.datetime) -> tuple[list[dict], list[dict]]:
    """-> (kev_recent, kev_vendors_30d) from the KEV JSON document."""
    today = now.date()
    recent_from = (today - dt.timedelta(days=KEV_WINDOW_DAYS)).isoformat()
    vendor_from = (today - dt.timedelta(days=VENDOR_DAYS)).isoformat()
    rows, vendors = [], collections.Counter()
    for v in (doc.get("vulnerabilities") if isinstance(doc, dict) else None) or []:
        if not isinstance(v, dict):
            continue
        cve, added = v.get("cveID"), _date(v.get("dateAdded"))
        if not isinstance(cve, str) or not _CVE.match(cve) or not added or added > today.isoformat():
            continue
        vendor = clean(v.get("vendorProject"), NAME_MAX)
        if added >= vendor_from and vendor:
            vendors[vendor] += 1
        if added < recent_from:
            continue
        row = {"cveID": cve, "vendor": vendor, "product": clean(v.get("product"), NAME_MAX),
               "name": clean(v.get("vulnerabilityName"), NAME_MAX), "date_added": added,
               "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
        if _date(v.get("dueDate")):
            row["due_date"] = v["dueDate"]
        rows.append(row)
    rows.sort(key=lambda r: r["cveID"])
    rows.sort(key=lambda r: r["date_added"], reverse=True)
    top = sorted(vendors.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:VENDOR_KEEP]
    return rows[:KEV_KEEP], [{"vendor": k, "count": n} for k, n in top]


def parse_rss(raw: bytes) -> list[dict]:
    """CISA advisories RSS -> up to ADV_KEEP newest items {title, link, published}. Hostile XML raises ValueError."""
    if len(raw) > MAX_RSS_BYTES:
        raise ValueError("RSS body too large")
    try:
        root = DET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as e:
        raise ValueError(f"unsafe XML refused: {type(e).__name__}") from e
    items = []
    for it in root.iter("item"):
        link = cisa_link((it.findtext("link") or "").strip())
        title = clean(it.findtext("title"), TITLE_MAX)
        try:
            pub = email.utils.parsedate_to_datetime((it.findtext("pubDate") or "").strip()).date().isoformat()
        except (TypeError, ValueError):
            pub = None
        if link and title and pub:
            items.append({"title": title, "link": link, "published": pub})
    items.sort(key=lambda x: x["link"])
    items.sort(key=lambda x: x["published"], reverse=True)
    return items[:ADV_KEEP]


def sanitize(doc) -> dict | None:
    """Re-apply every allowlist to a stored news document (also what the API serves). None if it is not a news doc."""
    if not isinstance(doc, dict):
        return None
    kev = []
    for r in doc.get("kev_recent") or []:
        if isinstance(r, dict) and isinstance(r.get("cveID"), str) and _CVE.match(r["cveID"]) and _date(r.get("date_added")):
            row = {"cveID": r["cveID"], "vendor": clean(r.get("vendor"), NAME_MAX), "product": clean(r.get("product"), NAME_MAX),
                   "name": clean(r.get("name"), NAME_MAX), "date_added": r["date_added"], "ransomware": r.get("ransomware") is True}
            if _date(r.get("due_date")):
                row["due_date"] = r["due_date"]
            kev.append(row)
    vendors = [{"vendor": clean(v.get("vendor"), NAME_MAX), "count": v["count"]} for v in doc.get("kev_vendors_30d") or []
               if isinstance(v, dict) and clean(v.get("vendor"), NAME_MAX) and isinstance(v.get("count"), int)
               and not isinstance(v.get("count"), bool) and 0 < v["count"] < 100000]
    advs = [{"title": clean(a.get("title"), TITLE_MAX), "link": cisa_link(a.get("link")), "published": a.get("published")}
            for a in doc.get("advisories") or [] if isinstance(a, dict)]
    advs = [a for a in advs if a["title"] and a["link"] and _date(a["published"])]
    fa = doc.get("fetched_at")
    return {"fetched_at": clean(fa, 40) if isinstance(fa, str) else None, "kev_recent": kev[:KEV_KEEP],
            "kev_vendors_30d": vendors[:VENDOR_KEEP], "advisories": advs[:ADV_KEEP]}


def page_view(doc) -> dict | None:
    """The slice the landing page gets; None when there is no usable news."""
    d = sanitize(doc)
    if d is None or not (d["kev_recent"] or d["kev_vendors_30d"] or d["advisories"]):
        return None
    return {"fetched_at": d["fetched_at"], "kev_recent": d["kev_recent"][:PAGE_KEV], "vendors": d["kev_vendors_30d"][:PAGE_VENDORS],
            "advisories": d["advisories"][:PAGE_ADV]}


def fetch_news(http, etag, prev_doc: dict | None, now: dt.datetime, kev_url: str = KEV_URL, rss_url: str = RSS_URL):
    """-> None when both upstreams answered 304, else (gz json bytes, count, etag, stats). A part that failed or was
    unchanged is taken from `prev_doc` (the last good shard). Raises when nothing could be refreshed (no upstream read,
    or one failed while the other was unchanged), so the sync records a failure and keeps the last good shard."""
    try:
        tags = json.loads(etag) if etag else {}
    except ValueError:
        tags = {}
    tags = tags if isinstance(tags, dict) else {}
    prev = sanitize(prev_doc)
    new_tags, stats, errors = dict(tags), {}, []
    kev_recent, vendors, advisories = (prev["kev_recent"], prev["kev_vendors_30d"], prev["advisories"]) if prev else ([], [], [])
    changed = ok = 0
    for k, url, cap in (("kev", kev_url, MAX_KEV_BYTES), ("rss", rss_url, MAX_RSS_BYTES)):
        try:
            hdr = {"If-None-Match": tags[k]} if prev and isinstance(tags.get(k), str) and tags[k] else {}
            r = get_with_retry(http, "GET", url, headers=hdr)
            if r.status_code == 304:
                ok += 1; stats[k] = "unchanged"; continue
            r.raise_for_status()
            if len(r.content) > cap:
                raise ValueError(f"{k} body over {cap} bytes")
            if k == "kev":
                nk, nv = parse_kev(r.json(), now)
                if not nv and not nk:
                    raise ValueError("KEV feed has no recent entries; refusing to overwrite")
                kev_recent, vendors = nk, nv
            else:
                na = parse_rss(r.content)
                if not na:
                    raise ValueError("RSS feed has no usable items; refusing to overwrite")
                advisories = na
            new_tags[k] = r.headers.get("etag"); changed += 1; ok += 1; stats[k] = "updated"
        except Exception as e:
            stats[k] = "failed"; errors.append(f"{k}: {type(e).__name__}: {e}"[:150])
    if not ok or (errors and not changed):
        raise RuntimeError("news: " + "; ".join(errors))
    if not changed:
        return None
    doc = {"fetched_at": now.isoformat(), "kev_recent": kev_recent, "kev_vendors_30d": vendors, "advisories": advisories}
    body = gzip.compress(json.dumps(sanitize(doc), separators=(",", ":"), sort_keys=True).encode(), mtime=0)
    if errors:
        stats["errors"] = errors
    return body, len(kev_recent) + len(advisories), json.dumps(new_tags, sort_keys=True), stats
