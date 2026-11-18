"""GET /api/public/threats: unauthenticated, read-only, cacheable summary of the advisory data Arachne already holds
(the OSV/CISA KEV/EPSS feed synced every 6 hours, plus its CISA news shard, or the bundled set when no feed is loaded). It feeds the landing page's
"Threat news" section. Strict allowlist: only the fields built below ever leave the process.
"""
from __future__ import annotations

import re
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from ..sync import news_feed
from .auth_routes import RateLimiter, _client_ip

CACHE_SECONDS = 300
LATEST = 12
SUMMARY_MAX = 160
EPSS_HIGH = 0.5
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")
_SEV = {"HIGH", "CRITICAL"}


def _summary(a) -> str:
    text = a.summary or (a.details or "").strip().split("\n", 1)[0]
    text = re.sub(r"\s+", " ", _CTRL.sub(" ", text)).strip()
    return text if len(text) <= SUMMARY_MAX else text[:SUMMARY_MAX - 1].rstrip() + "…"


def _fixed(a) -> str | None:
    for af in a.affected:
        for r in af.ranges:
            for ev in r.get("events", []):
                if ev.get("fixed"):
                    return str(ev["fixed"])[:64]
    return None


def _cves(a) -> list[str]:
    return [x for x in [a.id, *a.aliases] if x.startswith("CVE-")]


def build_threats(vulns) -> dict:
    advs = vulns.all_advisories() if vulns is not None else []
    kev, epss = (vulns.kev, vulns.epss) if vulns is not None else (set(), {})
    loaded = vulns.feed_loaded() if vulns is not None and hasattr(vulns, "feed_loaded") else None
    per_eco: dict[str, int] = {}
    known = high_epss = 0
    rows = []
    for a in advs:
        for e in {af.ecosystem for af in a.affected if af.ecosystem}:
            per_eco[e] = per_eco.get(e, 0) + 1
        cves = _cves(a)
        is_kev = any(c in kev for c in cves)
        score = max([epss.get(c, 0.0) for c in cves] or [0.0])
        known += is_kev
        high_epss += score >= EPSS_HIGH
        if (a.severity or "").upper() in _SEV:
            rows.append((a, is_kev, score))
    rows.sort(key=lambda r: r[0].id)
    rows.sort(key=lambda r: r[0].modified or "", reverse=True)
    rows.sort(key=lambda r: not r[1])                      # stable: KEV first, then newest, then id
    latest = []
    for a, is_kev, score in rows[:LATEST]:
        pk = []
        for af in a.affected:
            if af.name and af.name not in pk:
                pk.append(af.name)
        eco = next((af.ecosystem for af in a.affected if af.ecosystem), "")
        latest.append({"id": a.id, "aliases": [x for x in a.aliases if x.startswith("CVE-")][:3],
                       "summary": _summary(a), "severity": a.severity.upper(), "ecosystem": eco,
                       "packages": pk[:3], "fixed": _fixed(a), "kev": is_kev, "epss": round(score, 4),
                       "modified": (a.modified or "")[:10]})
    try:
        news = news_feed.page_view(vulns.news()) if vulns is not None and hasattr(vulns, "news") else None
    except Exception:              # news is optional: never costs the rest of the answer
        news = None
    return {"source": "feed" if loaded is not None else "bundled", "fetched_at": loaded or None, "news": news,
            "counts": {"total": len(advs), "known_exploited": known, "epss_high": high_epss,
                       "epss_threshold": EPSS_HIGH, "ecosystems": dict(sorted(per_eco.items()))},
            "latest": latest}


def threats_router(get_vulns, limiter: RateLimiter | None = None) -> APIRouter:
    """`get_vulns()` returns the VulnStore (or None). The computed answer is memoised for CACHE_SECONDS: it scans every
    advisory, and the data only changes daily."""
    limiter = limiter or RateLimiter(rate=60, per=60.0)
    r = APIRouter()
    memo: dict = {"at": 0.0, "body": None}
    lock = threading.Lock()

    @r.get("/api/public/threats")
    def threats(request: Request):
        if not limiter.allow(_client_ip(request)):
            raise HTTPException(429, "too many requests")
        with lock:
            if memo["body"] is None or time.monotonic() - memo["at"] > CACHE_SECONDS:
                try:
                    memo["body"] = build_threats(get_vulns())
                except Exception:      # never an error page for a marketing widget: the page shows its static fallback
                    return JSONResponse({"error": "unavailable"}, 503, headers={"cache-control": "no-store"})
                memo["at"] = time.monotonic()
            body = memo["body"]
        return JSONResponse(body, headers={"cache-control": f"public, max-age={CACHE_SECONDS}"})

    return r
