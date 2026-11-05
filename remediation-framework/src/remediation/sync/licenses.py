"""Licence gate for synced advisories, by OSV id prefix. Unlisted prefixes are REJECTED (default deny).

Permissive and admitted: GHSA (GitHub Advisory DB, CC-BY-4.0), PYSEC (PyPA, CC-BY-4.0), RUSTSEC (RustSec, CC0-1.0),
GO (Go Vulnerability DB, CC-BY-4.0). Explicitly refused: CGA (Chainguard, CC-BY-NC-ND), UBUNTU/USN (CC-BY-SA).
Everything else (DSA/DLA, RHSA, ALSA, MAL malware feed, OSV-, ...) is refused until its licence is reviewed and added here.
"""
from __future__ import annotations
import re

ADMIT = {
    "GHSA": ("CC-BY-4.0", "GitHub Advisory Database (CC-BY-4.0)"),
    "PYSEC": ("CC-BY-4.0", "PyPA advisory-database (CC-BY-4.0)"),
    "RUSTSEC": ("CC0-1.0", "RustSec advisory-db (CC0-1.0)"),
    "GO": ("CC-BY-4.0", "Go Vulnerability Database (CC-BY-4.0)"),
}
EXPLICIT_REFUSE = {"CGA": "Chainguard (CC-BY-NC-ND)", "UBUNTU": "Ubuntu (CC-BY-SA)", "USN": "Ubuntu (CC-BY-SA)"}


def prefix(vuln_id: str) -> str:
    m = re.match(r"^([A-Za-z]+)-", vuln_id)
    return m.group(1).upper() if m else ""


def admit(vuln_id: str):
    """-> (licence, attribution) or None."""
    return ADMIT.get(prefix(vuln_id))


def refusal_reason(vuln_id: str) -> str:
    p = prefix(vuln_id)
    return EXPLICIT_REFUSE.get(p, f"unreviewed licence for id prefix {p or '?'}")
