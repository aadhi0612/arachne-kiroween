"""OSV-schema-shaped records. Matching is ecosystem + package name only (never CPE)."""
from __future__ import annotations
import json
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
        """Build an Advisory from an OSV record. Tolerant of wrongly-typed fields (they are dropped or coerced); the one refusal is
        a record with no usable string `id`, which raises ValueError."""
        if not isinstance(d, dict) or not isinstance(d.get("id"), str) or not d["id"]:
            raise ValueError("OSV record has no usable id")
        aff = []
        for a in _list(d.get("affected")):
            if not isinstance(a, dict):
                continue
            pkg = a.get("package") if isinstance(a.get("package"), dict) else {}
            eco, name = _str(pkg.get("ecosystem")), _str(pkg.get("name"))
            ranges = []
            for r in _list(a.get("ranges")):
                if isinstance(r, dict) and r.get("type") in ("ECOSYSTEM", "SEMVER"):
                    ranges.append({"type": r["type"], "events": [ev for ev in _list(r.get("events")) if isinstance(ev, dict)]})
            aff.append(Affected(eco, norm_name(eco, name), ranges, [v for v in _list(a.get("versions")) if isinstance(v, str)]))
        ds = d.get("database_specific")
        sev = ds.get("severity") if isinstance(ds, dict) and isinstance(ds.get("severity"), str) else "UNKNOWN"
        refs = [r["url"] for r in _list(d.get("references")) if isinstance(r, dict) and isinstance(r.get("url"), str) and r["url"]]
        mod = d.get("modified")
        return Advisory(d["id"], [x for x in _list(d.get("aliases")) if isinstance(x, str)], _str(d.get("summary")), aff, sev, source,
                        license, attribution, verification, _str(d.get("details")), mod if isinstance(mod, str) else "", refs)

    @staticmethod
    def parse_osv(raw: "bytes | str", source: str = "unknown", license: str = "unknown", attribution: str = "",
                  verification: str = "unverified") -> "Advisory | None":
        """Parse serialised OSV JSON. Total: returns None (never raises) for anything that is not a usable OSV record."""
        try:
            doc = json.loads(raw)
            return Advisory.from_osv(doc, source, license, attribution, verification)
        except (ValueError, RecursionError, MemoryError):     # JSONDecodeError and UnicodeDecodeError are ValueErrors
            return None


def _list(x) -> list:
    return x if isinstance(x, list) else []


def _str(x) -> str:
    return x if isinstance(x, str) else ""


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
