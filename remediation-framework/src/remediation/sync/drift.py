"""OSV API drift watch: compare the live swagger to a committed snapshot."""
from __future__ import annotations
import hashlib, json

SWAGGER_URL = "https://osv.dev/docs/osv_service_v1.swagger.json"
REQUIRED_PATHS = ("/v1/query", "/v1/querybatch", "/v1/vulns/{id}")


def canonical_hash(doc: dict) -> str:
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compare(snapshot: dict, live: dict) -> dict:
    sp, lp = set(snapshot.get("paths", {})), set(live.get("paths", {}))
    sd, ld = snapshot.get("definitions", {}), live.get("definitions", {})
    changed_defs = sorted(k for k in set(sd) | set(ld) if sd.get(k) != ld.get(k))
    return {"same": canonical_hash(snapshot) == canonical_hash(live), "paths_added": sorted(lp - sp), "paths_removed": sorted(sp - lp),
            "definitions_changed": changed_defs, "required_paths_missing": [p for p in REQUIRED_PATHS if p not in lp]}
