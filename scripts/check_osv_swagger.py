"""Fails (exit 1) when the live OSV swagger differs from the committed snapshot, so the client gets reviewed/updated.
  python scripts/check_osv_swagger.py            # check
  python scripts/check_osv_swagger.py --update   # accept the new API (after updating the client)"""
import json, pathlib, sys
import httpx
sys.path.insert(0, "remediation-framework/src")
from remediation.sync.drift import SWAGGER_URL, canonical_hash, compare

snap = pathlib.Path("enterprise-security-kb/vulndb/osv_swagger.snapshot.json")
live = httpx.get(SWAGGER_URL, timeout=60, follow_redirects=True).raise_for_status().json()
old = json.loads(snap.read_text())
rep = compare(old, live)
if "--update" in sys.argv:
    snap.write_text(json.dumps(live, indent=1, sort_keys=True))
    snap.with_suffix(".sha256").write_text(canonical_hash(live) + "\n"); print("snapshot updated"); sys.exit(0)
print(json.dumps(rep, indent=1))
if not rep["same"] or rep["required_paths_missing"]:
    print("OSV API DRIFT DETECTED: review the diff and update remediation/sync/osv_client.py + the snapshot", file=sys.stderr); sys.exit(1)
