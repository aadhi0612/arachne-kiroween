"""Build the golden vulnerability set.

Each manifest row is a CURATOR ASSERTION (ecosystem, package, vulnerable version, CVE, expected lowest
fixed version for that version's branch). The script fetches the GitHub-advisory-backed OSV record,
runs OUR matcher on it and keeps the row only if the matcher agrees with the assertion. Mismatches are
written to golden_rejects.json and reported, never silently kept.
Needs network (api.osv.dev). Output: enterprise-security-kb/vulndb/golden/golden.json
"""
import json, sys, datetime, pathlib, argparse
import httpx
sys.path.insert(0, "remediation-framework/src")
from remediation import versions as V
from remediation.kbpaths import LANG_OF_OSV
from remediation.vulndb.models import Advisory, affected_ranges, norm_name

ap = argparse.ArgumentParser()
ap.add_argument("--check", action="store_true", help="verify only; write nothing")
ap.add_argument("--max-rejects", type=int, default=None, help="fail (exit 1, write nothing) if more rows are rejected than this; default = currently committed reject count")
args = ap.parse_args()
M = [
("PyPI","requests","2.30.0","CVE-2023-32681","2.31.0"),("PyPI","requests","2.19.1","CVE-2018-18074","2.20.0"),
("PyPI","pyyaml","5.3.1","CVE-2020-14343","5.4"),("PyPI","jinja2","3.1.2","CVE-2024-22195","3.1.3"),
("PyPI","urllib3","1.26.4","CVE-2021-33503","1.26.5"),("PyPI","urllib3","1.26.17","CVE-2023-45803","1.26.18"),
("PyPI","django","3.2.0","CVE-2021-31542","3.2.1"),("PyPI","django","4.2.0","CVE-2023-31047","4.2.1"),
("PyPI","flask","0.12.2","CVE-2018-1000656","0.12.3"),("PyPI","werkzeug","2.2.2","CVE-2023-25577","2.2.3"),
("PyPI","pillow","9.0.0","CVE-2022-22817","9.0.1"),("PyPI","cryptography","3.2","CVE-2020-36242","3.3.2"),
("PyPI","cryptography","41.0.0","CVE-2023-38325","41.0.2"),("PyPI","certifi","2022.5.18","CVE-2022-23491","2022.12.7"),
("PyPI","setuptools","65.0.0","CVE-2022-40897","65.5.1"),("PyPI","pyjwt","1.7.1","CVE-2022-29217","2.4.0"),
("PyPI","tornado","6.2","CVE-2023-28370","6.3.2"),("PyPI","aiohttp","3.8.4","CVE-2023-37276","3.8.5"),
("PyPI","paramiko","3.3.1","CVE-2023-48795","3.4.0"),("PyPI","idna","3.6","CVE-2024-3651","3.7"),
("PyPI","gunicorn","20.1.0","CVE-2024-1135","22.0.0"),("PyPI","lxml","4.9.0","CVE-2022-2309","4.9.1"),
("PyPI","fastapi","0.100.0","CVE-2024-24762","0.109.1"),
("npm","lodash","4.17.15","CVE-2020-8203","4.17.19"),("npm","lodash","4.17.20","CVE-2021-23337","4.17.21"),
("npm","minimist","1.2.5","CVE-2021-44906","1.2.6"),("npm","axios","0.21.0","CVE-2020-28168","0.21.1"),
("npm","axios","0.21.1","CVE-2021-3749","0.21.2"),("npm","express","4.17.1","CVE-2022-24999","4.17.3"),
("npm","jsonwebtoken","8.5.1","CVE-2022-23529","9.0.0"),("npm","node-fetch","2.6.0","CVE-2020-15168","2.6.1"),
("npm","ws","7.4.5","CVE-2021-32640","7.4.6"),("npm","ansi-regex","5.0.0","CVE-2021-3807","5.0.1"),
("npm","glob-parent","5.1.1","CVE-2020-28469","5.1.2"),("npm","moment","2.29.1","CVE-2022-24785","2.29.2"),
("npm","semver","7.3.7","CVE-2022-25883","7.5.2"),("npm","tar","6.1.0","CVE-2021-37701","6.1.7"),
("npm","decode-uri-component","0.2.0","CVE-2022-38900","0.2.1"),("npm","json5","2.2.1","CVE-2022-46175","2.2.2"),
("npm","word-wrap","1.2.3","CVE-2023-26115","1.2.4"),("npm","follow-redirects","1.14.0","CVE-2022-0155","1.14.7"),
("npm","qs","6.5.2","CVE-2022-24999","6.5.3"),("npm","path-to-regexp","0.1.7","CVE-2024-45296","0.1.10"),
("npm","jquery","3.4.1","CVE-2020-11022","3.5.0"),("npm","underscore","1.12.0","CVE-2021-23358","1.12.1"),
("npm","y18n","4.0.0","CVE-2020-7774","4.0.1"),("npm","yargs-parser","18.1.1","CVE-2020-7608","18.1.2"),
("npm","ini","1.3.5","CVE-2020-7788","1.3.6"),("npm","shelljs","0.8.4","CVE-2022-0144","0.8.5"),
("Maven","org.apache.logging.log4j:log4j-core","2.14.1","CVE-2021-44228","2.15.0"),
]
out, rejects = [], []
c = httpx.Client(timeout=30)
for eco, pkg, ver, cve, exp in M:
    try:
        vs = c.post("https://api.osv.dev/v1/query", json={"package":{"name":pkg,"ecosystem":eco},"version":ver}).json().get("vulns", [])
    except Exception as e:
        rejects.append({"row":[eco,pkg,ver,cve,exp],"why":f"network: {e}"}); continue
    rec = next((v for v in vs if v["id"].startswith("GHSA-") and cve in v.get("aliases", [])), None)
    if not rec:
        rejects.append({"row":[eco,pkg,ver,cve,exp],"why":"no GHSA record with that CVE alias for that version"}); continue
    full = c.get(f"https://api.osv.dev/v1/vulns/{rec['id']}").json()
    full["affected"] = [a for a in full.get("affected",[]) if a.get("package",{}).get("ecosystem")==eco and norm_name(eco,a["package"]["name"])==norm_name(eco,pkg)]
    full["details"] = full.get("details", "")[:600]      # advisory prose can embed PoC key material; golden rows only need the facts
    adv = Advisory.from_osv(full, "ghsa", "CC-BY-4.0", "GitHub Advisory Database, CC-BY-4.0")
    r = next((affected_ranges(a, ver) for a in adv.affected if affected_ranges(a, ver)), None)
    if not r or not r.get("fixed") or V.cmp(eco, r["fixed"], exp) != 0:
        rejects.append({"row":[eco,pkg,ver,cve,exp],"why":f"matcher says {r}"}); continue
    full["_verification"] = f"curator-asserted fixed={exp} for {ver}; cross-checked against live OSV/GHSA record on {datetime.date.today()} (not a human review)"
    full["_golden"] = {"from_version": ver, "expected_fixed": exp, "cve": cve}
    out.append(full)
kb = pathlib.Path("enterprise-security-kb")
prev_rejects = json.loads((kb/"vulndb"/"golden_rejects.json").read_text()) if (kb/"vulndb"/"golden_rejects.json").exists() else []
limit = args.max_rejects if args.max_rejects is not None else len(prev_rejects)
meta = {"source":"ghsa","license":"CC-BY-4.0","attribution":"GitHub Advisory Database (https://github.com/advisories), CC-BY-4.0, retrieved via OSV","verification":"see per-record _verification"}
by = {}
for r in out: by.setdefault(LANG_OF_OSV[r["affected"][0]["package"]["ecosystem"]], []).append(r)
print(f"kept={len(out)} rejected={len(rejects)} (allowed {limit})")
for r in rejects: print(" REJECT", r["row"][1], r["why"])
if len(rejects) > limit:
    print("CROSS-CHECK FAILED: more golden rows disagree with upstream than allowed; nothing written", file=sys.stderr); sys.exit(1)
if args.check: sys.exit(0)
changed = False
for lang, recs in by.items():
    f = kb/"languages"/lang/"golden"/"golden.json"; f.parent.mkdir(parents=True, exist_ok=True)
    old = {r["id"]: r for r in json.loads(f.read_text())["records"]} if f.exists() else {}
    for r in recs:      # keep the old verification stamp when nothing but the date would change (no daily diff noise)
        o = old.get(r["id"])
        if o and {k: v for k, v in o.items() if k != "_verification"} == {k: v for k, v in r.items() if k != "_verification"}: r["_verification"] = o["_verification"]
    new = json.dumps({"_meta": meta, "records": recs}, indent=1)
    if not f.exists() or f.read_text() != new: f.write_text(new); changed = True
(kb/"vulndb"/"golden_rejects.json").write_text(json.dumps(rejects, indent=1))
print("golden changed" if changed else "golden unchanged")
