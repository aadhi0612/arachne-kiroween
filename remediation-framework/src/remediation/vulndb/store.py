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
        self.kev = kev or set()
        self.epss = epss or {}
        self.providers = providers or []
        for a in advisories:
            self.add(a)

    def add(self, a: Advisory):
        if a.source.lower() in DENIED_SOURCES:
            raise LicenseError(f"source {a.source} is excluded by licence policy")
        if a.license not in ALLOWED_LICENSES:
            raise LicenseError(f"{a.id}: licence {a.license!r} not allowed")
        for af in a.affected:
            self._idx[(_norm_eco(af.ecosystem), af.name)].append(a)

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
        seen, out = set(), []
        for lst in self._idx.values():
            for a in lst:
                if a.id not in seen:
                    seen.add(a.id); out.append(a)
        return out

    def lookup(self, ecosystem: str, package: str, version: str) -> list[Match]:
        eco = _norm_eco(ecosystem)
        name = norm_name(eco, package)
        cands = list(self._idx.get((eco, name), []))
        for p in self.providers:
            try:
                cands.extend(p.query(eco, name, version))
            except Exception:   # provider failure must not break the offline path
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
