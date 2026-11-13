"""OSV-schema-shaped records. Matching is ecosystem + package name only (never CPE)."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from .. import versions as V


class FixState(str, Enum):
    FIXED = "fixed"
    NO_FIX_KNOWN = "no_fix_known"   # explicit state, never null


@dataclass
class Affected:
    ecosystem: str
    name: str
    ranges: list[dict]               # OSV events: [{"introduced":"0"},{"fixed":"1.2.3"}]
    versions: list[str] = field(default_factory=list)


@dataclass
class Advisory:
    id: str
    aliases: list[str]
    summary: str
    affected: list[Affected]
    severity: str = "UNKNOWN"
    source: str = "unknown"
    license: str = "unknown"
    attribution: str = ""
    verification: str = "unverified"
    details: str = ""
    modified: str = ""               # OSV `modified` (RFC 3339); "" when the record has none
    references: list[str] = field(default_factory=list)

    @staticmethod
    def from_osv(d: dict, source: str, license: str, attribution: str, verification: str = "unverified") -> "Advisory":
        aff = []
        for a in d.get("affected", []):
            pkg = a.get("package", {})
            ranges = []
            for r in a.get("ranges", []):
                if r.get("type") in ("ECOSYSTEM", "SEMVER"):
                    ranges.append({"type": r["type"], "events": r.get("events", [])})
            aff.append(Affected(pkg.get("ecosystem", ""), norm_name(pkg.get("ecosystem", ""), pkg.get("name", "")),
                                ranges, a.get("versions", [])))
        sev = (d.get("database_specific") or {}).get("severity", "UNKNOWN")
        refs = [r["url"] for r in d.get("references", []) if isinstance(r, dict) and r.get("url")]
        return Advisory(d["id"], d.get("aliases", []), d.get("summary", ""), aff, sev, source, license,
                        attribution, verification, d.get("details", ""), str(d.get("modified") or ""), refs)


def norm_name(ecosystem: str, name: str) -> str:
    if ecosystem.lower() == "pypi":
        import re
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def _norm_eco(e: str) -> str:
    return {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "crates.io": "crates.io", "packagist": "Packagist"}.get(e.lower(), e)


def package_key(ecosystem: str, name: str) -> tuple[str, str]:
    """(ecosystem, name) as every store key spells a package: the one normalisation shared by the advisory sync writer
    and the dependency inventory, so an inventory entry and an advisory of the same package always meet."""
    e = _norm_eco(ecosystem or "")
    return e, norm_name(e, name or "")


def affected_ranges(af: Affected, version: str) -> Optional[dict]:
    """Return {'fixed': str|None} if version is inside any affected range, else None."""
    eco = af.ecosystem
    try:
        v = V.parse(eco, version)
    except ValueError:
        return None
    for r in af.ranges:
        intro, fixed, last = None, None, None
        for ev in r["events"]:
            if "introduced" in ev:
                intro = ev["introduced"]
                fixed = last = None
            elif "fixed" in ev:
                fixed = ev["fixed"]
            elif "last_affected" in ev:
                last = ev["last_affected"]
            else:
                continue
            lo_ok = intro in (None, "0") or v >= V.parse(eco, intro)
            if lo_ok and fixed is not None and v < V.parse(eco, fixed):
                return {"fixed": fixed}
            if lo_ok and last is not None and v <= V.parse(eco, last):
                return {"fixed": None, "last_affected": last}
        # open-ended range: introduced with no fixed/last_affected
        if intro is not None and fixed is None and last is None:
            if intro == "0" or v >= V.parse(eco, intro):
                return {"fixed": None}
    if version in af.versions:      # explicit version list only (no usable range)
        return {"fixed": None, "listed": True}
    return None


@dataclass
class Match:
    advisory: Advisory
    package: str
    ecosystem: str
    installed: str
    fixed_versions: list[str]          # all fixed boundaries known for this package in this advisory
    fix_state: FixState
