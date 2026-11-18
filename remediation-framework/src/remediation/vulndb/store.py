"""File-based vulnerability store: OSV-shaped JSON + separate KEV/EPSS join tables.

Plugable providers (see providers.py) can supplement it; the file store is authoritative offline.
"""
from __future__ import annotations
import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Protocol
from .models import Advisory, Match, FixState, affected_ranges, norm_name, _norm_eco
from .. import versions as V

# Only these licences are accepted into the native dataset (brief: permissive sources only).
ALLOWED_LICENSES = {"CC-BY-4.0", "CC0-1.0", "public-domain", "Apache-2.0", "MIT", "fixture"}
DENIED_SOURCES = {"chainguard", "ubuntu"}   # CC-BY-NC-ND / CC-BY-SA: excluded


class LicenseError(ValueError):
    pass


class Provider(Protocol):
    name: str
    def query(self, ecosystem: str, package: str, version: str) -> list[Advisory]: ...


class VulnStore:
    def __init__(self, advisories: Iterable[Advisory] = (), kev: set[str] | None = None,
                 epss: dict[str, float] | None = None, providers: list | None = None):
        self._idx: dict[tuple[str, str], list[Advisory]] = defaultdict(list)
        self._kev_base: set[str] = kev or set()
        self._epss_base: dict[str, float] = epss or {}
        self._kev, self._epss = self._kev_base, self._epss_base
        self.providers = providers or []
        self._own: list[Advisory] = []            # the bundled advisories: the fallback under the synced feed
        self._remote = None                       # AdvisoryFeed (S3), attached by attach_feed()
        self._by_id: dict[str, Advisory] = {}     # id and every alias (upper-cased) -> advisory
        self._feed: list[Advisory] | None = None  # (modified, id)-ordered view, rebuilt lazily after add()
        for a in advisories:
            self.add(a)

    @staticmethod
    def _check(a: Advisory):
        if a.source.lower() in DENIED_SOURCES:
            raise LicenseError(f"source {a.source} is excluded by licence policy")
        if a.license not in ALLOWED_LICENSES:
            raise LicenseError(f"{a.id}: licence {a.license!r} not allowed")

    @staticmethod
    def _index(a: Advisory, idx, by_id):
        for af in a.affected:
            idx[(_norm_eco(af.ecosystem), af.name)].append(a)
        by_id[a.id.upper()] = a
        for al in a.aliases:
            by_id.setdefault(al.upper(), a)

    def add(self, a: Advisory):
        self._check(a)
        self._own.append(a)
        self._index(a, self._idx, self._by_id)
        self._feed = None

    # ---- the synced S3 feed (ADVISORY_BUCKET): loaded on top of the bundled set, refreshed on a TTL
    def attach_feed(self, feed) -> "VulnStore":
        """`feed` is a vulndb.feed.AdvisoryFeed. Nothing is fetched here: the first lookup after attach (and each lookup
        after the feed's TTL) calls it, so an unreachable bucket never blocks start-up and never loses loaded data."""
        self._remote = feed
        return self

    def _maybe_refresh(self):
        r = self._remote
        if r is not None and r.due() and r.refresh():
            self._apply(r.data)

    def _apply(self, data):
        """Rebuild the indexes from synced + bundled advisories (synced wins by id) and swap them in whole."""
        idx, by_id, synced = defaultdict(list), {}, []
        for a in data.advisories:
            try: self._check(a)
            except LicenseError: continue
            synced.append(a)
        ids = {a.id for a in synced}
        for a in synced + [b for b in self._own if b.id not in ids]:
            self._index(a, idx, by_id)
        self._idx, self._by_id, self._feed = idx, by_id, None
        self._kev, self._epss = self._kev_base | data.kev, {**self._epss_base, **data.epss}

    def feed_info(self) -> dict:
        """Synced-feed facts for the UI banner (manifest only; never loads shards)."""
        return self._remote.info() if self._remote is not None else {"enabled": False}

    def feed_loaded(self) -> str | None:
        """fetched_at of the synced feed data in use ("" if it carries none); None when no feed data is loaded."""
        d = getattr(self._remote, "data", None) if self._remote is not None else None
        return None if d is None else (d.fetched_at or "")

    def news(self) -> dict | None:
        """The synced security-news document (sync/news_feed.py), None when no feed or no news shard is loaded."""
        self._maybe_refresh()
        d = getattr(self._remote, "data", None) if self._remote is not None else None
        return getattr(d, "news", None)

    @property
    def kev(self) -> set[str]:
        self._maybe_refresh(); return self._kev

    @kev.setter
    def kev(self, v): self._kev_base = self._kev = v

    @property
    def epss(self) -> dict[str, float]:
        self._maybe_refresh(); return self._epss

    @epss.setter
    def epss(self, v): self._epss_base = self._epss = v

    @classmethod
    def load(cls, kb: Path, providers: list | None = None, synced_dir: Path | None = None) -> "VulnStore":
        """Load golden + fixture advisories from kb/languages/*, optional synced OSV/GHSA shards, and KEV/EPSS joins from kb/vulndb."""
        kb = Path(kb); advs = []
        files = sorted(kb.glob("languages/*/golden/*.json")) + sorted(kb.glob("languages/*/fixtures/advisories*.json"))
        for p in files:
            doc = json.loads(p.read_text()); meta = doc["_meta"]
            for rec in doc["records"]:
                advs.append(Advisory.from_osv(rec, meta["source"], meta["license"], meta["attribution"],
                                              rec.get("_verification", meta.get("verification", "unverified"))))
        v = kb / "vulndb"
        kev = {r["cveID"] for r in csv.DictReader((v / "kev.csv").open())} if (v / "kev.csv").exists() else set()
        epss = {r["cve"]: float(r["epss"]) for r in csv.DictReader((v / "epss.csv").open())} if (v / "epss.csv").exists() else {}
        store = cls(advs, kev, epss, providers)
        if synced_dir:
            from ..sync.shards import iter_shards
            for adv in iter_shards(Path(synced_dir)):
                try: store.add(adv)
                except LicenseError: continue
        return store

    def all_advisories(self) -> list[Advisory]:
        self._maybe_refresh()
        seen, out = set(), []
        for lst in self._idx.values():
            for a in lst:
                if a.id not in seen:
                    seen.add(a.id); out.append(a)
        return out

    def get(self, advisory_id: str) -> Advisory | None:
        """By id or any alias (CVE/GHSA/OSV), case-insensitive; local first, then authoritative providers."""
        self._maybe_refresh()
        hit = self._by_id.get((advisory_id or "").strip().upper())
        for p in self.providers:
            if hit is None and getattr(p, "authoritative", False):
                hit = p.get(advisory_id)
        return hit

    def by_package(self, ecosystem: str, package: str) -> list[Advisory]:
        """Every advisory naming this package: local, plus authoritative providers (the advisories table); no optional
        live providers, no version filter."""
        self._maybe_refresh()
        eco = _norm_eco(ecosystem)
        out, seen = [], set()
        cands = list(self._idx.get((eco, norm_name(eco, package)), []))
        for p in self.providers:
            if getattr(p, "authoritative", False):
                cands += p.query(eco, norm_name(eco, package), "")
        for a in cands:
            if a.id not in seen:
                seen.add(a.id); out.append(a)
        return out

    def feed(self) -> list[Advisory]:
        """All advisories ordered by (modified, id): a stable order for cursor paging."""
        self._maybe_refresh()
        if self._feed is None:
            self._feed = sorted(self.all_advisories(), key=lambda a: (a.modified, a.id))
        return self._feed

    def lookup(self, ecosystem: str, package: str, version: str) -> list[Match]:
        self._maybe_refresh()
        eco = _norm_eco(ecosystem)
        name = norm_name(eco, package)
        cands = list(self._idx.get((eco, name), []))
        for p in self.providers:
            try:
                cands.extend(p.query(eco, name, version))
            except Exception:   # an optional provider's failure must not break the offline path
                if getattr(p, "authoritative", False):
                    raise       # the advisories table is the data: an error must never read as "not vulnerable"
                continue
        out, seen = [], set()
        for a in cands:
            if a.id in seen:
                continue
            for af in a.affected:
                if _norm_eco(af.ecosystem) != eco or af.name != name:
                    continue
                if affected_ranges(af, version) is None:
                    continue
                fixes = sorted({ev["fixed"] for r in af.ranges for ev in r["events"] if "fixed" in ev},
                               key=lambda s: V.parse(eco, s))
                seen.add(a.id)
                out.append(Match(a, name, eco, version, fixes, FixState.FIXED if fixes else FixState.NO_FIX_KNOWN))
                break
        return out

    def enrich(self, m: Match) -> dict:
        cves = [x for x in [m.advisory.id, *m.advisory.aliases] if x.startswith("CVE-")]
        return {"kev": any(c in self.kev for c in cves),
                "epss": max([self.epss.get(c, 0.0) for c in cves] or [0.0])}

    def safe_floor(self, ecosystem: str, package: str, version: str) -> list[Match]:
        return self.lookup(ecosystem, package, version)
